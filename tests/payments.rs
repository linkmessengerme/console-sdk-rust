mod common;

use common::*;
use link_console_sdk::otp::SendRequest;
use link_console_sdk::payments::*;
use link_console_sdk::{Client, ClientOptions, Error, RetryConfig};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn fixtures() -> Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/payments.json"
    ))
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn fast_retry() -> RetryConfig {
    RetryConfig {
        max_retries: 2,
        initial_backoff: Duration::from_nanos(1),
        max_backoff: Duration::from_nanos(1),
    }
}

fn client(url: &str, options: ClientOptions) -> Client {
    Client::builder(CLIENT_ID, pem_of(&new_signing_key()), url)
        .options(options)
        .build()
        .unwrap()
}

/// The order and the full response re-encoded, for any payment method.
enum Out {
    Create(CreateOrderResponse),
    Get(GetOrderResponse),
    ByRef(GetOrderByMerchantReferenceResponse),
    Cancel(CancelOrderResponse),
    Fulfill(RecordFulfillmentResponse),
}

impl Out {
    fn order(&self) -> Option<&Order> {
        match self {
            Out::Create(o) => o.checkout.as_ref().and_then(|c| c.order.as_ref()),
            Out::Get(o) => o.order.as_ref(),
            Out::ByRef(o) => o.order.as_ref(),
            Out::Cancel(o) => o.order.as_ref(),
            Out::Fulfill(o) => o.order.as_ref(),
        }
    }

    fn json(&self) -> Value {
        match self {
            Out::Create(o) => serde_json::to_value(o),
            Out::Get(o) => serde_json::to_value(o),
            Out::ByRef(o) => serde_json::to_value(o),
            Out::Cancel(o) => serde_json::to_value(o),
            Out::Fulfill(o) => serde_json::to_value(o),
        }
        .unwrap()
    }
}

async fn call(c: &Client, name: &str, req: &Value) -> Result<Out, Error> {
    let p = c.payments();
    let req = req.clone();
    Ok(match name {
        "CreateOrder" => Out::Create(
            p.create_order(&serde_json::from_value(req).unwrap())
                .await?,
        ),
        "GetOrder" => Out::Get(p.get_order(&serde_json::from_value(req).unwrap()).await?),
        "GetOrderByMerchantReference" => Out::ByRef(
            p.get_order_by_merchant_reference(&serde_json::from_value(req).unwrap())
                .await?,
        ),
        "CancelOrder" => Out::Cancel(
            p.cancel_order(&serde_json::from_value(req).unwrap())
                .await?,
        ),
        "RecordFulfillment" => Out::Fulfill(
            p.record_fulfillment(&serde_json::from_value(req).unwrap())
                .await?,
        ),
        other => panic!("unknown method {other}"),
    })
}

#[tokio::test]
async fn contract_fixture_round_trip() {
    let fx = fixtures();
    for (name, tc) in fx["cases"].as_object().unwrap() {
        let path = tc["path"].as_str().unwrap().to_owned();
        let want_request = tc["request"].clone();
        let response = tc["response"].to_string();
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = calls.clone();
        let label = name.clone();
        let server = TestServer::start(move |r| {
            if r.path == "/oauth/v1/token" {
                assert_eq!(r.form()["scope"], "payments");
                return token_resp("pay");
            }
            c2.fetch_add(1, Ordering::SeqCst);
            assert_eq!(r.method, "POST", "{label}");
            assert_eq!(r.path, path, "{label}");
            assert_eq!(r.header("authorization"), Some("Bearer pay"));
            assert_eq!(r.header("accept"), Some("application/json"));
            assert_eq!(r.header("content-type"), Some("application/json"));
            assert_eq!(
                r.header("idempotency-key"),
                None,
                "payments use operation_id"
            );
            assert_eq!(r.json(), want_request, "{label}: wire request");
            Resp::json(200, response.clone())
        })
        .await;
        let c = client(&server.url, ClientOptions::new().no_retries());
        let out = call(&c, name, &tc["request"])
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        if let Out::Create(o) = &out {
            assert!(
                !o.checkout.as_ref().unwrap().method_available,
                "omitted bool defaults to false"
            );
        }
        if let Out::Fulfill(o) = &out {
            assert!(
                o.order.as_ref().unwrap().paid_at.is_some(),
                "missing paid_at"
            );
        }
        let order = out.order().unwrap_or_else(|| panic!("{name}: no order"));
        assert_eq!(
            order.product.as_ref().unwrap().version,
            9_223_372_036_854_775_807
        );
        assert_eq!(
            order.offer.as_ref().unwrap().amount_minor,
            9_007_199_254_740_993
        );
        assert_eq!(order.revision, 9_007_199_254_740_993);
        assert_eq!(order.created_at.unwrap().nanosecond(), 123_456_789);
        assert_eq!(order.environment, Environment::Test);
        // Re-encoding the decoded answer reproduces the wire JSON exactly.
        assert_eq!(out.json(), tc["response"], "{name}: response round trip");
    }
}

#[tokio::test]
async fn business_results_are_not_errors_or_retries() {
    let fx = fixtures();
    for (name, results) in fx["business"].as_object().unwrap() {
        for body in results.as_array().unwrap() {
            let calls = Arc::new(AtomicUsize::new(0));
            let c2 = calls.clone();
            let text = body.to_string();
            let server = TestServer::start(move |r| {
                if r.path == "/oauth/v1/token" {
                    return token_resp("pay");
                }
                c2.fetch_add(1, Ordering::SeqCst);
                Resp::json(200, text.clone())
            })
            .await;
            let c = client(&server.url, ClientOptions::new().retry(fast_retry()));
            let out = call(&c, name, &fx["cases"][name]["request"])
                .await
                .unwrap_or_else(|e| panic!("{name} {}: {e:?}", body["result"]));
            let got = out.json();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(got["result"], body["result"]);
            if body.get("order").is_none() {
                assert!(got.get("order").is_none(), "absent order was fabricated");
            }
        }
    }
}

#[tokio::test]
async fn proto_errors_map_to_error_classes() {
    let fx = fixtures();
    let get_req = fx["cases"]["GetOrder"]["request"].clone();
    for tc in fx["errors"].as_array().unwrap() {
        let status = tc["status"].as_u64().unwrap() as u16;
        let body = tc["body"].to_string();
        let server = TestServer::start(move |r| {
            if r.path == "/oauth/v1/token" {
                return token_resp("pay");
            }
            Resp::json(status, body.clone()).header("Retry-After", "2")
        })
        .await;
        let c = client(&server.url, ClientOptions::new().no_retries());
        let err = call(&c, "GetOrder", &get_req).await.err().unwrap();
        let api = err
            .api_error()
            .unwrap_or_else(|| panic!("{status}: {err:?}"));
        assert_eq!(api.status_code, status);
        assert_eq!(api.request_id.as_deref(), Some("req-payments"));
        assert_eq!(api.message, "payment request rejected");
        assert_eq!(api.details["trace_id"], "trace-payments");
        assert_eq!(api.code.as_deref(), tc["body"]["code"].as_str());
        assert_eq!(
            status == 401 || status == 403,
            err.is_authentication(),
            "{status}"
        );
        assert_eq!(status == 429, err.is_rate_limit(), "{status}");
        if status == 429 {
            assert_eq!(api.details["rate_limit"]["limit"], "9007199254740993");
            let Error::RateLimit(rl) = &err else {
                unreachable!()
            };
            assert_eq!(rl.retry_after.as_deref(), Some("2"));
        }
        if status == 422 {
            assert_eq!(api.details["field_violations"].as_array().unwrap().len(), 1);
        }
        if status == 404 {
            assert!(matches!(err, Error::Api(_)));
        }
    }
}

#[tokio::test]
async fn scopes_concurrent_cache_and_retry_with_unchanged_body() {
    let fx = fixtures();
    let tc = fx["cases"]["CreateOrder"].clone();
    let response = tc["response"].to_string();
    struct St {
        tokens: HashMap<String, usize>,
        bodies: Vec<Vec<u8>>,
        retry_phase: bool,
        payment_calls: usize,
    }
    let st = Arc::new(Mutex::new(St {
        tokens: HashMap::new(),
        bodies: Vec::new(),
        retry_phase: false,
        payment_calls: 0,
    }));
    let s = st.clone();
    let server = TestServer::start(move |r| {
        let mut st = s.lock().unwrap();
        if r.path == "/oauth/v1/token" {
            let scope = r.form()["scope"].clone();
            let n = st.tokens.entry(scope.clone()).or_default();
            *n += 1;
            return token_resp(&format!("{scope}-{n}"));
        }
        if r.path == "/sdk/v1/otp/send" {
            assert_eq!(
                r.header("authorization"),
                Some("Bearer otp-1"),
                "OTP token polluted"
            );
            return Resp::json(200, r#"{"status":"sent"}"#);
        }
        assert!(
            r.header("authorization")
                .unwrap()
                .starts_with("Bearer payments-"),
            "payment used another scope's token"
        );
        if st.retry_phase {
            st.payment_calls += 1;
            st.bodies.push(r.body.clone());
            match st.payment_calls {
                1 => return Resp::json(503, r#"{"code":"ERROR_CODE_UNAVAILABLE"}"#),
                2 => return Resp::json(401, r#"{"code":"ERROR_CODE_UNAUTHENTICATED"}"#),
                _ => {}
            }
        }
        Resp::json(200, response.clone())
    })
    .await;
    let c = client(&server.url, ClientOptions::new().retry(fast_retry()));
    let mut tasks = Vec::new();
    for i in 0..12 {
        let c = c.clone();
        let req = tc["request"].clone();
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                c.otp()
                    .send(&SendRequest::new("85251234567", "123456"), None)
                    .await
                    .map(|_| ())
            } else {
                call(&c, "CreateOrder", &req).await.map(|_| ())
            }
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    st.lock().unwrap().retry_phase = true;
    call(&c, "CreateOrder", &tc["request"]).await.unwrap();
    c.otp()
        .send(&SendRequest::new("85251234567", "123456"), None)
        .await
        .unwrap();
    let st = st.lock().unwrap();
    assert_eq!(st.tokens.get("otp"), Some(&1));
    assert_eq!(
        st.tokens.get("payments"),
        Some(&2),
        "401 re-mints only the payments token"
    );
    assert_eq!(st.tokens.len(), 2);
    assert_eq!(st.bodies.len(), 3);
    assert!(
        st.bodies.windows(2).all(|w| w[0] == w[1]),
        "retry body changed"
    );
}

#[tokio::test]
async fn invalid_mutations_rejected_before_io() {
    let url = closed_port_url().await;
    let c = client(&url, ClientOptions::new().no_retries());
    let fx = fixtures();
    let mut req: CreateOrderRequest =
        serde_json::from_value(fx["cases"]["CreateOrder"]["request"].clone()).unwrap();
    let p = c.payments();
    let check = |r: Result<(), Error>| {
        let err = r.unwrap_err();
        assert!(err.is_validation(), "{err:?}");
        assert!(err.to_string().contains("invalid payment request"));
    };

    let original = req.clone();
    req.operation_id = String::new();
    check(p.create_order(&req).await.map(|_| ()));
    req.operation_id = "00000000-0000-0000-0000-000000000000".into();
    check(p.create_order(&req).await.map(|_| ()));
    req.operation_id = "44444444-4444-4444-8444-44444444444A".into();
    check(p.create_order(&req).await.map(|_| ()));
    req = original.clone();
    req.payment.as_mut().unwrap().amount_minor = -1;
    check(p.create_order(&req).await.map(|_| ()));
    req = original.clone();
    req.product.as_mut().unwrap().version = 0;
    check(p.create_order(&req).await.map(|_| ()));
    req = original.clone();
    req.product = None;
    check(p.create_order(&req).await.map(|_| ()));
    req = original;
    req.payment = None;
    check(p.create_order(&req).await.map(|_| ()));

    check(
        p.cancel_order(&CancelOrderRequest::default())
            .await
            .map(|_| ()),
    );
    check(
        p.record_fulfillment(&RecordFulfillmentRequest {
            operation_id: "44444444-4444-4444-8444-444444444444".into(),
            ..Default::default()
        })
        .await
        .map(|_| ()),
    );
}

#[tokio::test]
async fn invalid_success_answers_are_invalid_response() {
    let fx = fixtures();
    let cases = [
        ("CreateOrder", r#"{}"#),
        (
            "CreateOrder",
            r#"{"result":"CREATE_ORDER_RESULT_CODE_UNSPECIFIED"}"#,
        ),
        ("CreateOrder", r#"{"result":"CREATE_ORDER_RESULT_CODE_OK"}"#),
        (
            "CreateOrder",
            r#"{"result":"CREATE_ORDER_RESULT_CODE_OK","checkout":{"checkout_session_id":"s"}}"#,
        ),
        ("GetOrder", r#"{}"#),
        ("GetOrderByMerchantReference", r#"{}"#),
        ("CancelOrder", r#"{"result":"CANCEL_ORDER_RESULT_CODE_OK"}"#),
        ("CancelOrder", r#"{"result":""}"#),
        (
            "RecordFulfillment",
            r#"{"result":"RECORD_FULFILLMENT_RESULT_CODE_OK"}"#,
        ),
        ("GetOrder", r#"{"order":{"revision":"not-a-number"}}"#),
        (
            "GetOrder",
            r#"{"order":{"revision":"9223372036854775808"}}"#,
        ),
    ];
    for (name, body) in cases {
        let server = TestServer::start(move |r| {
            if r.path == "/oauth/v1/token" {
                return token_resp("pay");
            }
            Resp::json(200, body)
        })
        .await;
        let c = client(&server.url, ClientOptions::new().no_retries());
        let err = call(&c, name, &fx["cases"][name]["request"])
            .await
            .err()
            .unwrap();
        assert!(err.is_invalid_response(), "{name} {body}: {err:?}");
    }
}

#[tokio::test]
async fn wire_numbers_and_unknown_enums_are_tolerated() {
    let server = TestServer::start(|r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("pay");
        }
        Resp::json(
            200,
            r#"{"order":{"order_id":"o","status":"ORDER_STATUS_SOMETHING_NEW","revision":9007199254740993,
                "offer":{"amount_minor":9223372036854775807,"version":"1"},"environment":"ENVIRONMENT_LIVE",
                "created_at":"2026-10-28T05:00:00.5+05:00"}}"#,
        )
    })
    .await;
    let c = client(&server.url, ClientOptions::new().no_retries());
    let out = c
        .payments()
        .get_order(&GetOrderRequest::new("app", "o"))
        .await
        .unwrap();
    let order = out.order.unwrap();
    assert_eq!(order.revision, 9_007_199_254_740_993);
    assert_eq!(order.offer.as_ref().unwrap().amount_minor, i64::MAX);
    assert_eq!(
        order.status,
        OrderStatus::Unknown("ORDER_STATUS_SOMETHING_NEW".into())
    );
    assert_eq!(order.status.as_str(), "ORDER_STATUS_SOMETHING_NEW");
    assert_eq!(order.environment, Environment::Live);
    assert_eq!(order.fulfillment_status, FulfillmentStatus::Unspecified);
    assert_eq!(order.created_at.unwrap().unix_timestamp(), 1_793_145_600);
    assert_eq!(order.paid_at, None);
    let encoded = serde_json::to_value(&order).unwrap();
    assert_eq!(encoded["revision"], "9007199254740993");
    assert_eq!(encoded["status"], "ORDER_STATUS_SOMETHING_NEW");
}
