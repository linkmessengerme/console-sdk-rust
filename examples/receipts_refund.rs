//! Refunds part of an issued receipt.
//!
//! ```sh
//! LINK_KEY_FILE=./<client_id>.json LINK_RECEIPT_ID=<receipt id> \
//!   cargo run --example receipts_refund
//! ```
//!
//! The refund goes to the recipient of the original receipt. `LINK_API_BASE_URL`
//! optionally overrides the API URL, for example a local mock server.

use link_console_sdk::receipts::{CreateRequest, Kind, Line, ReceiptRefusal};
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
    let sale_id = required("LINK_RECEIPT_ID");

    // No phone or mini app user here: a refund always goes to the original recipient.
    let mut request = CreateRequest::new(Kind::Refund)
        .external_id("order-42-refund-1")
        .currency("USD")
        .locale("en-US")
        .line(Line {
            pack: "100 g".into(),
            ..Line::new("Green tea", 1.0, 450, 450)
        });
    request.ref_receipt_id = sale_id;
    request.purpose = "Item out of stock".into();

    match client.receipts().create(&request, None).await {
        Ok(r) => println!("refund {} number={}", r.id, r.number),
        Err(e) => {
            match e.receipt_refusal() {
                Some(ReceiptRefusal::RefundExceedsTotal) => {
                    eprintln!("the refunds would exceed the original total")
                }
                Some(ReceiptRefusal::RefNotFound) => eprintln!("no such receipt to refund"),
                // An Error::Api with HTTP 409 and no result code means the receipt has
                // reached its refund limit and cannot be changed any more.
                _ => return Err(e),
            }
            std::process::exit(1);
        }
    }
    Ok(())
}
