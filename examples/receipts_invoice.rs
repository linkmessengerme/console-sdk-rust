//! Issues an invoice, then marks it paid.
//!
//! ```sh
//! LINK_KEY_FILE=./<client_id>.json cargo run --example receipts_invoice
//! ```
//!
//! An invoice is a receipt the user pays later. Close it with
//! `mark_invoice_paid` once the money arrives, or with `cancel_invoice`.
//! `LINK_API_BASE_URL` optionally overrides the API URL, for example a local
//! mock server.

use link_console_sdk::receipts::{
    CreateRequest, Kind, Line, MarkPaidRequest, PaymentInfo, PaymentMethod, ReceiptRefusal,
};
use link_console_sdk::{Client, ClientOptions, Error};
use time::{Duration, OffsetDateTime};

fn required(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            eprintln!("set {name} before running");
            std::process::exit(2);
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let options =
        ClientOptions::new().base_url(std::env::var("LINK_API_BASE_URL").unwrap_or_default());
    let client = Client::from_file_with(required("LINK_KEY_FILE"), options)?;

    let mut request = CreateRequest::new(Kind::Invoice)
        .external_id("invoice-1001")
        .phone("+15555550100")
        .currency("USD")
        .locale("en-US")
        .line(Line::new("Monthly plan", 1.0, 1500, 1500));
    request.due_at = Some(OffsetDateTime::now_utc() + Duration::days(3));
    let invoice = client.receipts().create(&request, None).await?;
    println!("invoice {} state={}", invoice.id, invoice.state);

    // Later, when the payment arrives. Marking it paid again is safe.
    let paid = MarkPaidRequest {
        external_id: "invoice-1001".into(),
        payment: Some(PaymentInfo {
            method: PaymentMethod::CardOnline,
            label: "Visa 4242".into(),
        }),
        ..Default::default()
    };
    match client.receipts().mark_invoice_paid(&paid, None).await {
        Ok(r) => println!("invoice {} state={}", r.id, r.state),
        Err(e) if e.receipt_refusal() == Some(ReceiptRefusal::InvoiceClosed) => {
            eprintln!("the invoice was cancelled");
            std::process::exit(1);
        }
        Err(e) => return Err(e),
    }

    // Or, to withdraw it instead:
    //   client.receipts().cancel_invoice(
    //       &CancelRequest { external_id: "invoice-1001".into(), reason: "Order changed".into(), ..Default::default() },
    //       None,
    //   ).await?;
    Ok(())
}
