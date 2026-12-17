//! Test-only merchant lifecycle: create, read, look up and cancel an order.
//! It does not run the native checkout or grant goods.
//!
//! Set LINK_TEST_KEY_FILE, LINK_APP_ID, LINK_VERIFIED_BUYER_SUB,
//! LINK_MERCHANT_ORDER_ID, LINK_PAYMENT_CURRENCY, LINK_PAYMENT_METHOD and two
//! distinct persisted UUIDs LINK_CREATE_OPERATION_ID / LINK_CANCEL_OPERATION_ID,
//! then run `cargo run --example miniapp_payments`.

use link_console_sdk::payments::{
    CancelOrderRequest, CreateOrderRequest, CreateOrderResultCode,
    GetOrderByMerchantReferenceRequest, GetOrderRequest, PaymentTerms, ProductKind,
    ProductSnapshot, TestOutcome,
};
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
    let client = Client::from_file(required("LINK_TEST_KEY_FILE"))?;
    if client.credentials_info().environment != "test" {
        eprintln!("this example requires Test credentials");
        std::process::exit(2);
    }
    // Persist these operation UUIDs and the entire request in your backend before
    // the first call. Reuse them unchanged when rerunning after a lost response.
    let app_id = required("LINK_APP_ID");
    let request = CreateOrderRequest {
        app_id: app_id.clone(),
        operation_id: required("LINK_CREATE_OPERATION_ID"),
        merchant_order_id: required("LINK_MERCHANT_ORDER_ID"),
        // From an authenticated, verified Mini App backend session, never an
        // arbitrary buyer identity supplied by Mini App JavaScript.
        buyer_sub: required("LINK_VERIFIED_BUYER_SUB"),
        product: Some(ProductSnapshot {
            sku: "coins-100".into(),
            version: 1,
            name: "100 coins".into(),
            kind: ProductKind::Consumable,
        }),
        payment: Some(PaymentTerms {
            amount_minor: 1250,
            currency: required("LINK_PAYMENT_CURRENCY"),
            method: required("LINK_PAYMENT_METHOD"),
        }),
        test_outcome: Some(TestOutcome::Success),
    };
    let cancel_operation_id = required("LINK_CANCEL_OPERATION_ID");
    if cancel_operation_id == request.operation_id {
        eprintln!("use distinct persisted UUIDs for create and cancel");
        std::process::exit(2);
    }

    let payments = client.payments();
    let created = payments.create_order(&request).await?;
    if created.result != CreateOrderResultCode::Ok {
        eprintln!("business result: {}", created.result);
        std::process::exit(1);
    }
    let order_id = created
        .checkout
        .and_then(|c| c.order)
        .map(|o| o.order_id)
        .unwrap_or_default();

    let current = payments
        .get_order(&GetOrderRequest::new(&app_id, &order_id))
        .await?;
    let found = payments
        .get_order_by_merchant_reference(&GetOrderByMerchantReferenceRequest::new(
            &app_id,
            &request.merchant_order_id,
        ))
        .await?;
    if found.order.as_ref().map(|o| o.order_id.as_str()) != Some(order_id.as_str()) {
        eprintln!("merchant reference mismatch");
        std::process::exit(1);
    }
    let cancelled = payments
        .cancel_order(&CancelOrderRequest {
            app_id,
            order_id: order_id.clone(),
            operation_id: cancel_operation_id,
        })
        .await?;
    let status = current
        .order
        .map(|o| o.status.to_string())
        .unwrap_or_default();
    println!(
        "order={order_id} status={status} cancel_result={}",
        cancelled.result
    );
    // record_fulfillment is shown in README.md. Call it only after PAID and an
    // idempotent item grant + durable receipt committed in your own database.
    Ok(())
}
