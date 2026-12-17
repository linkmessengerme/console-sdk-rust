//! Sends an OTP code.
//!
//! ```sh
//! LINK_KEY_FILE=link-oauth-client.json LINK_PHONE=+85251234567 cargo run --example send_otp
//! ```

use link_console_sdk::otp::{locale, SendRequest};
use link_console_sdk::{Client, Error};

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
    // The JSON key-file downloaded from Link Console carries client_id,
    // private_key and the API URLs.
    let client = Client::from_file(required("LINK_KEY_FILE"))?;

    let request = SendRequest::new(required("LINK_PHONE"), "123456").locale(locale::EN);
    // Use a stable business key so a retry after a lost response is deduplicated.
    let sent = client
        .otp()
        .send(&request, Some("signup:user-123:attempt-1"))
        .await;
    match sent {
        Ok(out) => println!("request_id={} status={}", out.request_id, out.status),
        Err(e) if e.is_rate_limit() => eprintln!("rate limited, retry later: {e}"),
        Err(e) if e.is_authentication() => eprintln!("check the key-file and scopes: {e}"),
        Err(e) => return Err(e),
    }
    Ok(())
}
