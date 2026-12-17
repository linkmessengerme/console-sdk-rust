//! Sends a sale receipt to a Link user and reads it back.
//!
//! ```sh
//! LINK_KEY_FILE=./<client_id>.json cargo run --example receipts_create_sale
//! ```
//!
//! Receipts are in beta: they work once Link enables them for your project.
//! Use a Test key file while you integrate. `LINK_API_BASE_URL` optionally
//! overrides the API URL, for example a local mock server.

use link_console_sdk::receipts::{
    CreateRequest, Kind, Line, PaymentInfo, PaymentMethod, ReceiptRefusal,
};
use link_console_sdk::{Client, ClientOptions, Error};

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

    // Amounts are integers in minor units (cents for USD). The idempotency key is
    // derived from external_id, so repeating this call after a timeout never
    // issues a second receipt.
    let mut request = CreateRequest::new(Kind::Sale)
        .external_id("order-42")
        .phone("+15555550100") // or .miniapp_subject(app_id, sub) for a user of your mini app
        .currency("USD")
        .locale("en-US")
        .line(Line {
            pack: "100 g".into(),
            ..Line::new("Green tea", 2.0, 450, 900)
        });
    request.delivery_fee = 300;
    request.payment = Some(PaymentInfo {
        method: PaymentMethod::CardOnline,
        label: "Visa 4242".into(),
    });

    match client.receipts().create(&request, None).await {
        Ok(r) => println!(
            "receipt {} number={} delivery={}",
            r.id, r.number, r.delivery_status
        ),
        Err(e) => {
            match e.receipt_refusal() {
                Some(ReceiptRefusal::RecipientNotFound) => {
                    eprintln!("this phone number has no Link account")
                }
                Some(ReceiptRefusal::RecipientLimit | ReceiptRefusal::SenderNotReady) => {
                    eprintln!("not sent; try again later with the same external_id")
                }
                _ => return Err(e),
            }
            std::process::exit(1);
        }
    }

    // Delivery is asynchronous; read the receipt later (or subscribe to receipt webhooks).
    let current = client.receipts().get_by_external_id("order-42").await?;
    println!(
        "total={} {} delivery={}",
        current.total, current.currency, current.delivery_status
    );
    Ok(())
}
