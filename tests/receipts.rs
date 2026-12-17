mod common;

use common::*;
use link_console_sdk::receipts::*;
use link_console_sdk::{Client, ClientOptions, Error, RetryConfig};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::macros::datetime;

const RECEIPT_ID: &str = "0b6c1d36-9a4e-4d3c-8f55-0a5b1f7a2c10";
const REF_JSON: &str = r#"{"id":"0b6c1d36-9a4e-4d3c-8f55-0a5b1f7a2c10","number":"A-1","kind":"RECEIPT_KIND_SALE","state":"paid","revision":1,"delivery_status":"queued","verify_url":"https://verify.example/r/abc","issued_at":"2026-12-01T10:00:00Z"}"#;

type Calls = Arc<Mutex<Vec<Req>>>;

/// Answers every receipts request with `status`/`body` and records it.
async fn receipts_server(status: u16, body: String) -> (TestServer, Calls) {
    let calls: Calls = Arc::new(Mutex::new(Vec::new()));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            assert_eq!(r.form()["scope"], "receipts");
            return token_resp("rcpt");
        }
        assert_eq!(r.method, "POST");
        assert_eq!(r.header("content-type"), Some("application/json"));
        c.lock().unwrap().push(r);
        Resp::json(status, body.clone())
    })
    .await;
    (server, calls)
}

fn client(url: &str) -> Client {
    Client::builder(CLIENT_ID, pem_of(&new_signing_key()), url)
        .no_retries()
        .build()
        .unwrap()
}

fn sample_create() -> CreateRequest {
    let mut req = CreateRequest::new(Kind::Sale)
        .external_id("order-1")
        .phone("+15555550100")
        .currency("USD")
        .locale("en-US")
        .line(Line::new("Tea", 2.0, 500, 1000));
    req.delivery_fee = 100;
    req
}

fn ok_create() -> String {
    format!(r#"{{"result":"CREATE_RECEIPT_RESULT_CODE_OK","receipt":{REF_JSON}}}"#)
}

#[tokio::test]
async fn create_sends_idempotency_key_and_scope() {
    let (server, calls) = receipts_server(200, ok_create()).await;
    let r = client(&server.url)
        .receipts()
        .create(&sample_create(), None)
        .await
        .unwrap();
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.path, "/sdk/v1/receipts");
    assert_eq!(call.header("authorization"), Some("Bearer rcpt"));
    let key = call.header("idempotency-key").unwrap();
    assert_eq!(
        key,
        link_console_sdk::idempotency_key_from_external_id("order-1")
    );
    let body = call.json();
    assert_eq!(body["kind"], "RECEIPT_KIND_SALE");
    assert_eq!(body["phone"], "+15555550100");
    assert_eq!(body["currency"], "USD");
    assert_eq!(body["locale"], "en-US");
    assert_eq!(body["delivery_fee"], "100");
    let line = &body["lines"][0];
    assert_eq!(line["unit_price"], "500");
    assert_eq!(line["amount"], "1000");
    assert_eq!(line["qty"], Value::from(2.0));
    assert!(line.get("pack").is_none());
    for absent in ["discount", "total", "miniapp_subject", "due_at"] {
        assert!(
            body.get(absent).is_none(),
            "{absent} must be omitted: {body}"
        );
    }
    assert_eq!(r.id, RECEIPT_ID);
    assert_eq!(r.kind, Kind::Sale);
    assert_eq!(r.delivery_status, "queued");
    assert_eq!(r.revision, 1);
    assert_eq!(r.issued_at, Some(datetime!(2026-12-01 10:00:00 UTC)));
}

#[test]
fn external_id_key_matches_shared_vector() {
    assert_eq!(
        link_console_sdk::idempotency_key_from_external_id("order-42"),
        "ext-3bf8b157c4238eefe5ae4a66eca81c6b887d4dce"
    );
}

#[tokio::test]
async fn create_without_key_or_external_id_fails_locally() {
    let (server, calls) = receipts_server(200, ok_create()).await;
    let c = client(&server.url);
    let mut req = sample_create();
    req.external_id.clear();
    let err = c.receipts().create(&req, None).await.unwrap_err();
    assert!(err.is_validation(), "{err:?}");
    let msg = err.to_string();
    assert!(
        msg.contains("external_id") && msg.contains("idempotency key"),
        "{msg}"
    );
    assert_eq!(calls.lock().unwrap().len(), 0);
    c.receipts().create(&req, Some("caller-key")).await.unwrap();
    assert_eq!(
        calls.lock().unwrap()[0].header("idempotency-key"),
        Some("caller-key")
    );
}

#[tokio::test]
async fn mark_paid_by_receipt_id_uses_paid_key() {
    let (server, calls) = receipts_server(
        200,
        format!(r#"{{"result":"MARK_INVOICE_PAID_RESULT_CODE_OK","receipt":{REF_JSON}}}"#),
    )
    .await;
    let req = MarkPaidRequest {
        receipt_id: RECEIPT_ID.into(),
        ..Default::default()
    };
    client(&server.url)
        .receipts()
        .mark_invoice_paid(&req, None)
        .await
        .unwrap();
    assert_eq!(
        calls.lock().unwrap()[0].header("idempotency-key"),
        Some(format!("paid-{RECEIPT_ID}").as_str())
    );
}

#[tokio::test]
async fn unknown_kind_in_response_is_kept() {
    let body = ok_create().replace("RECEIPT_KIND_SALE", "RECEIPT_KIND_FUTURE");
    let (server, _) = receipts_server(200, body).await;
    let r = client(&server.url)
        .receipts()
        .create(&sample_create(), None)
        .await
        .unwrap();
    assert_eq!(r.kind, Kind::Unknown("RECEIPT_KIND_FUTURE".into()));
}

#[tokio::test]
async fn create_passes_caller_key_and_rejects_bad_keys_before_sending() {
    let (server, calls) = receipts_server(200, ok_create()).await;
    let c = client(&server.url);
    c.receipts()
        .create(&sample_create(), Some("order-1:v1"))
        .await
        .unwrap();
    assert_eq!(
        calls.lock().unwrap()[0].header("idempotency-key"),
        Some("order-1:v1")
    );
    for bad in ["bad key".to_owned(), "k".repeat(129)] {
        let err = c
            .receipts()
            .create(&sample_create(), Some(&bad))
            .await
            .unwrap_err();
        assert!(err.is_validation(), "{err:?}");
    }
    // 128 characters is the limit.
    c.receipts()
        .create(&sample_create(), Some(&"k".repeat(128)))
        .await
        .unwrap();
    assert_eq!(
        calls.lock().unwrap().len(),
        2,
        "invalid keys must not reach the network"
    );
}

#[tokio::test]
async fn create_maps_recipient_not_found() {
    let (server, _) = receipts_server(
        404,
        r#"{"result":"CREATE_RECEIPT_RESULT_CODE_RECIPIENT_NOT_FOUND"}"#.into(),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .create(&sample_create(), None)
        .await
        .unwrap_err();
    assert_eq!(
        err.receipt_refusal(),
        Some(ReceiptRefusal::RecipientNotFound)
    );
    let Error::ReceiptResult(re) = &err else {
        panic!("{err:?}")
    };
    assert_eq!(re.result, "CREATE_RECEIPT_RESULT_CODE_RECIPIENT_NOT_FOUND");
    assert_eq!(re.short_code, "RECIPIENT_NOT_FOUND");
    assert_eq!(re.status_code(), 404);
    assert!(re.receipt.is_none());
    assert_ne!(
        err.receipt_refusal(),
        Some(ReceiptRefusal::IdempotencyConflict)
    );
    assert_eq!(err.status_code(), Some(404));
    assert!(!err.is_authentication() && !err.is_rate_limit());
    assert!(err.to_string().contains("recipient not found"));
}

#[tokio::test]
async fn create_maps_every_refusal() {
    let cases = [
        (
            "IDEMPOTENCY_CONFLICT",
            409,
            ReceiptRefusal::IdempotencyConflict,
        ),
        (
            "RECIPIENT_NOT_FOUND",
            404,
            ReceiptRefusal::RecipientNotFound,
        ),
        ("RECIPIENT_LIMIT", 429, ReceiptRefusal::RecipientLimit),
        (
            "MERCHANT_NOT_ENABLED",
            403,
            ReceiptRefusal::MerchantNotEnabled,
        ),
        (
            "PHONE_SEND_NOT_ALLOWED",
            403,
            ReceiptRefusal::PhoneSendNotAllowed,
        ),
        (
            "MINIAPP_NOT_IN_PROJECT",
            403,
            ReceiptRefusal::MiniappNotInProject,
        ),
        ("INVALID_TOTALS", 422, ReceiptRefusal::InvalidTotals),
        ("REF_NOT_FOUND", 422, ReceiptRefusal::RefNotFound),
        (
            "REFUND_EXCEEDS_TOTAL",
            422,
            ReceiptRefusal::RefundExceedsTotal,
        ),
        ("SENDER_NOT_READY", 503, ReceiptRefusal::SenderNotReady),
    ];
    for (code, status, want) in cases {
        let (server, _) = receipts_server(
            status,
            format!(r#"{{"result":"CREATE_RECEIPT_RESULT_CODE_{code}"}}"#),
        )
        .await;
        let err = client(&server.url)
            .receipts()
            .create(&sample_create(), None)
            .await
            .unwrap_err();
        assert_eq!(err.receipt_refusal(), Some(want), "{code}: {err:?}");
        assert_eq!(err.receipt_result().unwrap().short_code, code);
        assert_eq!(want.as_str(), code);
    }
    // An unknown result is still a refusal, without a known short code.
    let (server, _) = receipts_server(
        422,
        r#"{"result":"CREATE_RECEIPT_RESULT_CODE_SOMETHING_NEW"}"#.into(),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .create(&sample_create(), None)
        .await
        .unwrap_err();
    let re = err.receipt_result().unwrap();
    assert_eq!(re.refusal, None);
    assert_eq!(re.short_code, "SOMETHING_NEW");
}

fn retrying_client(url: &str) -> Client {
    Client::builder(CLIENT_ID, pem_of(&new_signing_key()), url)
        .options(ClientOptions::new().retry(RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_nanos(1),
            max_backoff: Duration::from_nanos(1),
        }))
        .build()
        .unwrap()
}

#[tokio::test]
async fn business_refusals_are_never_retried() {
    for (status, code, want) in [
        (429, "RECIPIENT_LIMIT", ReceiptRefusal::RecipientLimit),
        (503, "SENDER_NOT_READY", ReceiptRefusal::SenderNotReady),
    ] {
        let (server, calls) = receipts_server(
            status,
            format!(r#"{{"result":"CREATE_RECEIPT_RESULT_CODE_{code}"}}"#),
        )
        .await;
        let err = retrying_client(&server.url)
            .receipts()
            .create(&sample_create(), None)
            .await
            .unwrap_err();
        assert_eq!(err.receipt_refusal(), Some(want), "{code}: {err:?}");
        assert_eq!(err.status_code(), Some(status));
        assert_eq!(calls.lock().unwrap().len(), 1, "{code} must not be retried");
    }
}

#[tokio::test]
async fn gateway_errors_without_result_are_retried_with_the_same_key() {
    let (server, calls) = receipts_server(
        503,
        r#"{"code":"ERROR_CODE_UNAVAILABLE","detail":"receipts dependency unavailable; retry the same request"}"#
            .into(),
    )
    .await;
    let err = retrying_client(&server.url)
        .receipts()
        .create(&sample_create(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api(_)), "{err:?}");
    assert_eq!(err.status_code(), Some(503));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    let key = calls[0].header("idempotency-key");
    assert_eq!(
        key,
        Some(link_console_sdk::idempotency_key_from_external_id("order-1").as_str())
    );
    assert!(calls.iter().all(|r| r.header("idempotency-key") == key));
    assert!(calls.iter().all(|r| r.body == calls[0].body));
}

#[tokio::test]
async fn create_requires_currency_and_locale_before_any_request() {
    let (server, calls) = receipts_server(200, ok_create()).await;
    let c = client(&server.url);
    for (field, currency, locale) in [
        ("currency", "", "en-US"),
        ("currency", "usd", "en-US"),
        ("locale", "USD", ""),
        ("locale", "USD", "en_US"),
    ] {
        let req = sample_create().currency(currency).locale(locale);
        let err = c.receipts().create(&req, Some("k-1")).await.unwrap_err();
        assert!(err.is_validation(), "{err:?}");
        assert!(
            err.to_string().contains(&format!("{field} is required")),
            "{err}"
        );
    }
    assert_eq!(calls.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn mark_invoice_paid_invoice_closed_is_typed() {
    let (server, calls) = receipts_server(
        409,
        format!(
            r#"{{"result":"MARK_INVOICE_PAID_RESULT_CODE_INVOICE_CLOSED","receipt":{REF_JSON}}}"#
        ),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .mark_invoice_paid(
            &MarkPaidRequest {
                external_id: "inv-1".into(),
                payment: Some(PaymentInfo {
                    method: PaymentMethod::CardOnline,
                    label: "Visa 6411".into(),
                }),
                paid_at: Some(datetime!(2026-12-02 08:30:00.25 UTC)),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.receipt_refusal(), Some(ReceiptRefusal::InvoiceClosed));
    let re = err.receipt_result().unwrap();
    assert_eq!(
        re.receipt.as_ref().unwrap().id,
        RECEIPT_ID,
        "refusal keeps the receipt ref"
    );
    let calls = calls.lock().unwrap();
    let call = &calls[0];
    assert_eq!(call.path, "/sdk/v1/receipts/invoices/mark-paid");
    assert_eq!(
        call.header("idempotency-key"),
        Some(
            format!(
                "paid-{}",
                link_console_sdk::idempotency_key_from_external_id("inv-1")
            )
            .as_str()
        )
    );
    let body = call.json();
    assert_eq!(body["external_id"], "inv-1");
    assert!(body.get("receipt_id").is_none());
    assert_eq!(body["payment"]["method"], "PAYMENT_METHOD_CARD_ONLINE");
    assert_eq!(body["payment"]["label"], "Visa 6411");
    assert_eq!(body["paid_at"], "2026-12-02T08:30:00.25Z");
}

#[tokio::test]
async fn cancel_invoice_maps_not_invoice_and_not_found() {
    let (server, calls) = receipts_server(
        422,
        r#"{"result":"CANCEL_INVOICE_RESULT_CODE_NOT_INVOICE"}"#.into(),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .cancel_invoice(
            &CancelRequest {
                receipt_id: RECEIPT_ID.into(),
                reason: "duplicate".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.receipt_refusal(), Some(ReceiptRefusal::NotInvoice));
    let call = calls.lock().unwrap()[0].clone();
    assert_eq!(call.path, "/sdk/v1/receipts/invoices/cancel");
    assert_eq!(
        call.header("idempotency-key"),
        Some(format!("cancel-{RECEIPT_ID}").as_str())
    );
    assert_eq!(call.json()["reason"], "duplicate");

    let (server, _) = receipts_server(
        404,
        r#"{"result":"CANCEL_INVOICE_RESULT_CODE_NOT_FOUND"}"#.into(),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .cancel_invoice(
            &CancelRequest {
                external_id: "x".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.receipt_refusal(), Some(ReceiptRefusal::NotFound));
}

#[tokio::test]
async fn writes_require_exactly_one_ref_and_valid_create() {
    let (server, calls) = receipts_server(200, "{}".into()).await;
    let c = client(&server.url);
    for req in [
        MarkPaidRequest::default(),
        MarkPaidRequest {
            receipt_id: "a".into(),
            external_id: "b".into(),
            ..Default::default()
        },
    ] {
        let err = c
            .receipts()
            .mark_invoice_paid(&req, None)
            .await
            .unwrap_err();
        assert!(err.is_validation(), "{err:?}");
    }
    let err = c
        .receipts()
        .cancel_invoice(&CancelRequest::default(), None)
        .await
        .unwrap_err();
    assert!(err.is_validation());
    let err = c
        .receipts()
        .create(&CreateRequest::default(), None)
        .await
        .unwrap_err();
    assert!(err.is_validation());
    let both = sample_create().miniapp_subject("app", "sub");
    let err = c.receipts().create(&both, None).await.unwrap_err();
    assert!(err.is_validation());
    for id in ["", "  "] {
        assert!(c.receipts().get(id).await.unwrap_err().is_validation());
        assert!(c
            .receipts()
            .get_by_external_id(id)
            .await
            .unwrap_err()
            .is_validation());
    }
    assert_eq!(calls.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn get_parses_lines_string_money_and_delivery_error() {
    let (server, calls) = receipts_server(
        200,
        r#"{"receipt":{"id":"0b6c1d36-9a4e-4d3c-8f55-0a5b1f7a2c10","external_id":"order-1","number":"A-1","kind":"RECEIPT_KIND_INVOICE","state":"awaiting","revision":3,"delivery_status":"failed","delivery_error":"PRICE_NOT_SET","verify_url":"","issued_at":"2026-12-01T10:00:00Z","currency":"USD","total":"9007199254740993","refunded_total":"250","due_at":"2026-12-31T00:00:00Z","lines":[{"name":"Tea","pack":"100 g","qty":2.5,"unit_price":"500","amount":"1250"}]}}"#.into(),
    )
    .await;
    let got = client(&server.url)
        .receipts()
        .get(RECEIPT_ID)
        .await
        .unwrap();
    let call = calls.lock().unwrap()[0].clone();
    assert_eq!(call.path, "/sdk/v1/receipts/get");
    assert_eq!(call.header("idempotency-key"), None);
    assert_eq!(call.json()["receipt_id"], RECEIPT_ID);
    assert_eq!(got.total, 9_007_199_254_740_993);
    assert_eq!(got.refunded_total, 250);
    assert_eq!(got.delivery_status, "failed");
    assert_eq!(got.delivery_error, "PRICE_NOT_SET");
    assert_eq!(got.kind, Kind::Invoice);
    assert!(got.due_at.is_some());
    assert!(got.paid_at.is_none());
    assert_eq!(got.currency, "USD");
    assert_eq!(got.revision, 3);
    assert_eq!(got.lines.len(), 1);
    let line = &got.lines[0];
    assert_eq!(line.qty, 2.5);
    assert_eq!(line.unit_price, 500);
    assert_eq!(line.amount, 1250);
    assert_eq!(line.pack, "100 g");
}

#[tokio::test]
async fn get_by_external_id_uses_path_and_no_key() {
    let (server, calls) = receipts_server(
        200,
        r#"{"receipt":{"id":"0b6c1d36-9a4e-4d3c-8f55-0a5b1f7a2c10","external_id":"order-1","kind":"RECEIPT_KIND_SALE","total":"10"}}"#.into(),
    )
    .await;
    let got = client(&server.url)
        .receipts()
        .get_by_external_id("order-1")
        .await
        .unwrap();
    assert_eq!(got.external_id, "order-1");
    assert_eq!(got.total, 10);
    let call = calls.lock().unwrap()[0].clone();
    assert_eq!(call.path, "/sdk/v1/receipts/by-external-id");
    assert_eq!(call.header("idempotency-key"), None);
    assert_eq!(call.json()["external_id"], "order-1");
}

#[tokio::test]
async fn unknown_receipt_is_api_404_and_bad_answers_are_invalid() {
    let (server, _) = receipts_server(
        404,
        r#"{"code":"ERROR_CODE_NOT_FOUND","detail":"receipt not found","request_id":"req-r"}"#
            .into(),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .get(RECEIPT_ID)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api(_)), "{err:?}");
    assert_eq!(err.status_code(), Some(404));
    assert_eq!(
        err.api_error().unwrap().request_id.as_deref(),
        Some("req-r")
    );

    // Authentication errors keep their own class even on write routes.
    let (server, _) = receipts_server(
        403,
        r#"{"code":"ERROR_CODE_PERMISSION_DENIED","detail":"no scope"}"#.into(),
    )
    .await;
    let err = client(&server.url)
        .receipts()
        .create(&sample_create(), None)
        .await
        .unwrap_err();
    assert!(err.is_authentication(), "{err:?}");

    for body in [r#"{}"#, r#"{"receipt":{"id":""}}"#] {
        let (server, _) = receipts_server(200, body.into()).await;
        let err = client(&server.url)
            .receipts()
            .get(RECEIPT_ID)
            .await
            .unwrap_err();
        assert!(err.is_invalid_response(), "{body}: {err:?}");
    }
    for body in [
        r#"{"receipt":{"id":"x"}}"#.to_owned(),
        format!(r#"{{"result":"MARK_INVOICE_PAID_RESULT_CODE_OK","receipt":{REF_JSON}}}"#),
        r#"{"result":"CREATE_RECEIPT_RESULT_CODE_OK","receipt":{"id":""}}"#.to_owned(),
    ] {
        let (server, _) = receipts_server(200, body.clone()).await;
        let err = client(&server.url)
            .receipts()
            .create(&sample_create(), None)
            .await
            .unwrap_err();
        assert!(err.is_invalid_response(), "{body}: {err:?}");
    }
}

#[tokio::test]
async fn create_wire_with_total_and_miniapp_subject() {
    let (server, calls) = receipts_server(200, ok_create()).await;
    let req = CreateRequest::new(Kind::Invoice)
        .currency("USD")
        .locale("en-US")
        .miniapp_subject("33333333-3333-4333-8333-333333333333", "verified-sub")
        .total(9_223_372_036_854_775_807);
    client(&server.url)
        .receipts()
        .create(&req, Some("k-1"))
        .await
        .unwrap();
    let body = calls.lock().unwrap()[0].json();
    assert_eq!(body["total"], "9223372036854775807");
    assert_eq!(body["miniapp_subject"]["sub"], "verified-sub");
    assert!(body.get("phone").is_none());
    assert!(body.get("lines").is_none());
    assert!(body.get("delivery_fee").is_none());
}
