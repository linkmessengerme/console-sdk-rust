mod common;

use common::*;
use link_console_sdk::{
    is_valid_idempotency_key, new_idempotency_key, Client, ClientOptions, Error,
};
use serde_json::{json, Value};

fn key_file(overrides: Value) -> String {
    let mut m = json!({
        "type": "link_oauth_client",
        "client_id": CLIENT_ID,
        "private_key": pem_of(&new_signing_key()),
        "api_base_url": "https://api-sdk.example.test",
        "token_url": "https://api-sdk.example.test/oauth/v1/token",
        "issuer": "https://api-sdk.example.test",
        "environment": "live",
        "project_id": "11111111-1111-1111-1111-111111111111",
    });
    let obj = m.as_object_mut().unwrap();
    for (k, v) in overrides.as_object().unwrap() {
        if v.is_null() {
            obj.remove(k);
        } else {
            obj.insert(k.clone(), v.clone());
        }
    }
    m.to_string()
}

fn assert_config_err(result: Result<Client, Error>) -> String {
    match result {
        Err(Error::Config(msg)) => msg,
        other => panic!("expected config error, got {other:?}"),
    }
}

#[test]
fn loads_valid_oauth_client_file() {
    let client = Client::from_json(key_file(json!({}))).unwrap();
    let info = client.credentials_info();
    assert_eq!(info.client_id, CLIENT_ID);
    assert_eq!(info.credentials_type, "link_oauth_client");
    assert_eq!(info.environment, "live");
    assert_eq!(info.project_id, "11111111-1111-1111-1111-111111111111");
    assert_eq!(info.api_base_url, "https://api-sdk.example.test");
    assert!(!format!("{client:?}").contains("PRIVATE KEY"));
}

#[test]
fn loads_from_file_path() {
    let dir =
        std::env::temp_dir().join(format!("link-sdk-test-{}", new_idempotency_key().unwrap()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("key.json");
    std::fs::write(&path, key_file(json!({"environment": " test "}))).unwrap();
    let client = Client::from_file(&path).unwrap();
    assert_eq!(client.credentials_info().environment, "test");
    std::fs::remove_dir_all(&dir).unwrap();
    assert_config_err(Client::from_file(dir.join("missing.json")));
    assert_config_err(Client::from_file(""));
}

#[tokio::test]
async fn derives_token_url_and_issuer() {
    // token_url and issuer are derived from api_base_url: the token request goes to
    // <base>/oauth/v1/token and the assertion audience is the base.
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let s = seen.clone();
    let server = TestServer::start(move |r| {
        s.lock().unwrap().push(r.clone());
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        Resp::json(200, r#"{"request_id":"r","status":"queued"}"#)
    })
    .await;
    let json = key_file(
        json!({"token_url": null, "issuer": null, "api_base_url": format!("{}/", server.url)}),
    );
    let client = Client::from_json(json).unwrap();
    client
        .otp()
        .send(
            &link_console_sdk::otp::SendRequest::new("+85251234567", "123456"),
            None,
        )
        .await
        .unwrap();
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs[0].path, "/oauth/v1/token");
    let assertion = reqs[0].form()["client_assertion"].clone();
    let claims = decode_segment(assertion.split('.').nth(1).unwrap());
    assert_eq!(claims["aud"], server.url.as_str());
}

#[test]
fn rejects_wrong_type() {
    let msg = assert_config_err(Client::from_json(key_file(json!({"type": "service_key"}))));
    assert!(msg.contains("type"));
}

#[test]
fn rejects_missing_client_id() {
    assert_config_err(Client::from_json(key_file(json!({"client_id": null}))));
    assert_config_err(Client::from_json(key_file(json!({"client_id": "  "}))));
}

#[test]
fn requires_api_base_url() {
    assert_config_err(Client::from_json(key_file(
        json!({"api_base_url": null, "token_url": null, "issuer": null}),
    )));
    for bad in [
        "ftp://api.example.test",
        "api.example.test",
        "https://api.example.test/#frag",
    ] {
        assert_config_err(Client::from_json(key_file(json!({"api_base_url": bad}))));
    }
}

#[test]
fn rejects_bad_private_key_without_leaking() {
    let bad = "totally-not-a-pem-private-key";
    let msg = assert_config_err(Client::from_json(key_file(json!({"private_key": bad}))));
    assert!(!msg.contains(bad));
    let pem_like = "-----BEGIN PRIVATE KEY-----\nAAAAsecretmaterial\n-----END PRIVATE KEY-----";
    let msg = assert_config_err(Client::from_json(key_file(
        json!({"private_key": pem_like}),
    )));
    assert!(!msg.contains("secretmaterial"));
    let msg = assert_config_err(Client::from_json(
        "{\"private_key\": \"secret-in-broken-json",
    ));
    assert!(!msg.contains("secret"));
}

#[test]
fn builder_requires_base_url_and_valid_key() {
    let pem = pem_of(&new_signing_key());
    assert_config_err(Client::builder(CLIENT_ID, pem.clone(), "").build());
    assert_config_err(Client::builder("", pem.clone(), "https://api.example.test").build());
    assert_config_err(Client::builder(CLIENT_ID, "nope", "https://api.example.test").build());
    let client = Client::builder(CLIENT_ID, pem, "https://api.example.test/")
        .user_agent_suffix("my-backend/1.0")
        .build()
        .unwrap();
    assert_eq!(
        client.credentials_info().api_base_url,
        "https://api.example.test"
    );
}

#[test]
fn base_url_override_keeps_issuer() {
    let client = Client::from_json_with(
        key_file(json!({})),
        ClientOptions::new().base_url("https://regional.example.test/"),
    )
    .unwrap();
    assert_eq!(
        client.credentials_info().api_base_url,
        "https://regional.example.test"
    );
}

#[test]
fn generated_idempotency_key_is_valid_uuid_v4() {
    let key = new_idempotency_key().unwrap();
    assert!(is_valid_idempotency_key(&key));
    let b = key.as_bytes();
    assert_eq!(key.len(), 36);
    assert_eq!(b[14], b'4');
    assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'));
    assert_ne!(key, new_idempotency_key().unwrap());
}

#[test]
fn idempotency_key_rejects_spaces() {
    assert!(!is_valid_idempotency_key("bad key"));
    assert!(!is_valid_idempotency_key(""));
    assert!(!is_valid_idempotency_key(&"a".repeat(256)));
    assert!(is_valid_idempotency_key("signup:user-123:attempt_1"));
}

/// A JSON `null` in a key-file string field is treated as absent, like Go's
/// `encoding/json`: optional fields get their derived defaults, required
/// ones fail validation with the usual message.
#[tokio::test]
async fn null_fields_in_key_file_are_absent() {
    let tokens = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Req>::new()));
    let t = tokens.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            t.lock().unwrap().push(r);
            return token_resp("test-token");
        }
        Resp::json(
            200,
            r#"{"request_id":"r","phone":"+85251234567","status":"queued"}"#,
        )
    })
    .await;
    let pem = pem_of(&new_signing_key());
    let file = json!({
        "type": "link_oauth_client",
        "client_id": CLIENT_ID,
        "private_key": pem,
        "api_base_url": server.url,
        "token_url": null,
        "issuer": null,
        "environment": null,
        "project_id": null,
    })
    .to_string();
    let client = Client::from_json(&file).unwrap();
    let info = client.credentials_info();
    assert_eq!(info.environment, "");
    assert_eq!(info.project_id, "");
    assert_eq!(info.api_base_url, server.url);

    // token_url and issuer were derived from api_base_url.
    client.otp().send(&otp_req(), None).await.unwrap();
    let tokens = tokens.lock().unwrap();
    assert_eq!(tokens.len(), 1);
    let assertion = tokens[0].form()["client_assertion"].clone();
    let claims = decode_segment(assertion.split('.').nth(1).unwrap());
    assert_eq!(claims["aud"], Value::String(server.url.clone()));

    // Required fields set to null fail like missing ones.
    let with_null = |field: &str| {
        let mut v: Value = serde_json::from_str(&file).unwrap();
        v[field] = Value::Null;
        v.to_string()
    };
    assert!(assert_config_err(Client::from_json(with_null("type"))).contains("type"));
    assert!(assert_config_err(Client::from_json(with_null("client_id"))).contains("client_id"));
    assert!(assert_config_err(Client::from_json(with_null("private_key"))).contains("private_key"));
    assert!(
        assert_config_err(Client::from_json(with_null("api_base_url"))).contains("api_base_url")
    );
}

fn otp_req() -> link_console_sdk::otp::SendRequest {
    link_console_sdk::otp::SendRequest::new("+85251234567", "123456")
}
