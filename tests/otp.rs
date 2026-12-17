mod common;

use common::*;
use link_console_sdk::otp::{locale, SendRequest};
use link_console_sdk::{Client, Error};
use std::sync::{Arc, Mutex};

async fn otp_server(response: &'static str) -> (TestServer, Arc<Mutex<Vec<Req>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("test-token");
        }
        assert_eq!(r.path, "/sdk/v1/otp/send");
        s.lock().unwrap().push(r);
        Resp::json(200, response)
    })
    .await;
    (server, seen)
}

fn client(url: &str) -> Client {
    Client::builder(CLIENT_ID, pem_of(&new_signing_key()), url)
        .no_retries()
        .build()
        .unwrap()
}

#[tokio::test]
async fn normalizes_phone_and_sends_bearer() {
    let (server, seen) =
        otp_server(r#"{"request_id":"req_123","phone":"+85251234567","status":"queued"}"#).await;
    let out = client(&server.url)
        .otp()
        .send(
            &SendRequest::new(" 85251234567 ", " 123456 "),
            Some(" signup:user-123:attempt-1 "),
        )
        .await
        .unwrap();
    assert_eq!(out.phone, "+85251234567");
    assert_eq!(out.request_id, "req_123");
    let reqs = seen.lock().unwrap();
    let body = reqs[0].json();
    assert_eq!(body["phone"], "+85251234567");
    assert_eq!(body["code"], "123456");
    assert_eq!(reqs[0].header("authorization"), Some("Bearer test-token"));
    assert_eq!(reqs[0].header("x-link-signature"), None);
    assert_eq!(
        reqs[0].header("idempotency-key"),
        Some("signup:user-123:attempt-1")
    );
}

#[tokio::test]
async fn passes_locale_template_and_variables() {
    let (server, seen) = otp_server(
        r#"{"request_id":"req_123","phone":"+85251234567","status":"queued","template_used":"tpl_a1b2c3d4e5f6g7h8","locale_used":"en"}"#,
    )
    .await;
    let out = client(&server.url)
        .otp()
        .send(
            &SendRequest::new("85251234567", "123456")
                .locale(locale::EN)
                .template_id("tpl_a1b2c3d4e5f6g7h8")
                .variable("name", "Alex"),
            None,
        )
        .await
        .unwrap();
    let body = seen.lock().unwrap()[0].json();
    assert_eq!(body["locale"], "en");
    assert_eq!(body["template_id"], "tpl_a1b2c3d4e5f6g7h8");
    assert_eq!(body["variables"]["name"], "Alex");
    assert_eq!(out.template_used, "tpl_a1b2c3d4e5f6g7h8");
    assert_eq!(out.locale_used, "en");
}

#[tokio::test]
async fn omits_empty_locale_and_fills_phone() {
    let (server, seen) = otp_server(r#"{"request_id":"req_123","status":"queued"}"#).await;
    let out = client(&server.url)
        .otp()
        .send(
            &SendRequest::new("+85298765432", "123456").locale("  "),
            None,
        )
        .await
        .unwrap();
    assert_eq!(out.phone, "+85298765432");
    let reqs = seen.lock().unwrap();
    let raw = String::from_utf8(reqs[0].body.clone()).unwrap();
    for absent in ["locale", "template_id", "variables"] {
        assert!(!raw.contains(absent), "{absent} must be omitted: {raw}");
    }
    // A generated key is a UUIDv4.
    let key = reqs[0].header("idempotency-key").unwrap();
    assert_eq!(key.len(), 36);
    assert_eq!(&key[14..15], "4");
}

#[tokio::test]
async fn rejects_invalid_input_before_io() {
    let url = closed_port_url().await;
    let c = client(&url);
    for phone in [
        "bad phone",
        "",
        "+085251234567",
        "1234567",
        "+85251234567123456",
    ] {
        let err = c
            .otp()
            .send(&SendRequest::new(phone, "123456"), None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{phone}: {err:?}");
        assert!(err.to_string().contains("phone must contain 8-15 digits"));
    }
    for code in ["12", "12345678901", "12 34", "12-34"] {
        let err = c
            .otp()
            .send(&SendRequest::new("+85251234567", code), None)
            .await
            .unwrap_err();
        assert!(err.is_validation(), "{code}: {err:?}");
    }
    let err = c
        .otp()
        .send(&SendRequest::new("+85251234567", "123456"), Some("bad key"))
        .await
        .unwrap_err();
    assert!(err.is_validation());
}
