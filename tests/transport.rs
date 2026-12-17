mod common;

use common::*;
use ed25519_dalek::{Signature, VerifyingKey};
use link_console_sdk::otp::SendRequest;
use link_console_sdk::{Client, ClientOptions, Error, RetryConfig};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn fast_retry(max_retries: u32) -> RetryConfig {
    RetryConfig {
        max_retries,
        initial_backoff: Duration::from_nanos(1),
        max_backoff: Duration::from_nanos(1),
    }
}

fn client_for(server: &TestServer, options: ClientOptions) -> Client {
    Client::builder(CLIENT_ID, pem_of(&new_signing_key()), &server.url)
        .options(options)
        .build()
        .unwrap()
}

fn otp_req() -> SendRequest {
    SendRequest::new("+85251234567", "123456")
}

#[tokio::test]
async fn maps_otp_envelope_error() {
    let server = TestServer::start(|r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("test-token");
        }
        Resp::json(
            401,
            r#"{"error":{"code":"INVALID_TOKEN","message":"invalid or expired access token"}}"#,
        )
        .header("X-Request-Id", "req-1")
    })
    .await;
    let client = client_for(&server, ClientOptions::new().no_retries());
    let err = client
        .otp()
        .send(&otp_req(), Some("idem-1"))
        .await
        .unwrap_err();
    assert!(err.is_authentication(), "{err:?}");
    let api = err.api_error().unwrap();
    assert_eq!(api.code.as_deref(), Some("INVALID_TOKEN"));
    assert_eq!(api.message, "invalid or expired access token");
    assert_eq!(api.request_id.as_deref(), Some("req-1"));
    assert_eq!(api.status_code, 401);
    assert!(err.to_string().contains("INVALID_TOKEN (401)"));
}

#[tokio::test]
async fn maps_error_classes_and_defaults() {
    type Check = fn(&Error) -> bool;
    let cases: Vec<(u16, &str, Check)> = vec![
        (
            409,
            r#"{"error":{"code":"IDEMPOTENCY_KEY_CONFLICT","message":"different body"}}"#,
            Error::is_idempotency,
        ),
        (
            429,
            r#"{"error":{"code":"TOO_MANY_REQUESTS","message":"slow down"}}"#,
            Error::is_rate_limit,
        ),
        (
            403,
            r#"{"error":{"code":"INSUFFICIENT_SCOPE","message":"no"}}"#,
            Error::is_authentication,
        ),
        (
            400,
            r#"{"error":{"code":"INVALID_PHONE","message":"bad"}}"#,
            |e| matches!(e, Error::Api(_)),
        ),
        (502, "<html>bad gateway</html>", |e| {
            matches!(e, Error::Api(_))
        }),
    ];
    for (status, body, check) in cases {
        let server = TestServer::start(move |r| {
            if r.path == "/oauth/v1/token" {
                return token_resp("t");
            }
            Resp::json(status, body).header("Retry-After", "7")
        })
        .await;
        let client = client_for(&server, ClientOptions::new().no_retries());
        let err = client.otp().send(&otp_req(), None).await.unwrap_err();
        assert!(check(&err), "{status}: {err:?}");
        assert_eq!(err.status_code(), Some(status));
        if status == 429 {
            let Error::RateLimit(rl) = &err else {
                unreachable!()
            };
            assert_eq!(rl.retry_after.as_deref(), Some("7"));
        }
        if status == 502 {
            let api = err.api_error().unwrap();
            assert_eq!(api.message, "Bad Gateway");
            assert_eq!(api.code, None);
            assert_eq!(api.body, b"<html>bad gateway</html>");
        }
    }
}

#[tokio::test]
async fn retries_request_in_progress_with_same_key_and_body() {
    let calls = Arc::new(Mutex::new(Vec::<Req>::new()));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        let mut calls = c.lock().unwrap();
        calls.push(r);
        if calls.len() == 1 {
            return Resp::json(409, r#"{"error":{"code":"IDEMPOTENCY_KEY_CONFLICT","message":"request with this idempotency key is still in progress","details":{"reason":"request_in_progress"}}}"#);
        }
        Resp::json(200, r#"{"request_id":"r","phone":"+85251234567","status":"queued"}"#)
    })
    .await;
    let client = client_for(&server, ClientOptions::new().retry(fast_retry(1)));
    let out = client.otp().send(&otp_req(), Some("idem-1")).await.unwrap();
    assert_eq!(out.status, "queued");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].header("idempotency-key"), Some("idem-1"));
    assert_eq!(calls[1].header("idempotency-key"), Some("idem-1"));
    assert_eq!(calls[0].body, calls[1].body);
}

#[tokio::test]
async fn retries_transient_statuses_then_returns_last_error() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        c.fetch_add(1, Ordering::SeqCst);
        Resp::json(
            503,
            r#"{"error":{"code":"UNAVAILABLE","message":"try later"}}"#,
        )
    })
    .await;
    let client = client_for(&server, ClientOptions::new().retry(fast_retry(2)));
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert_eq!(err.status_code(), Some(503));
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // A non-retryable answer is returned at once.
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        c.fetch_add(1, Ordering::SeqCst);
        Resp::json(400, r#"{"error":{"code":"INVALID_PHONE","message":"bad"}}"#)
    })
    .await;
    let client = client_for(&server, ClientOptions::new().retry(fast_retry(2)));
    client.otp().send(&otp_req(), None).await.unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn mints_bearer_with_verifiable_assertion() {
    let key = new_signing_key();
    let public: VerifyingKey = key.verifying_key();
    let seen = Arc::new(Mutex::new(Vec::<Req>::new()));
    let s = seen.clone();
    let server = TestServer::start(move |r| {
        s.lock().unwrap().push(r.clone());
        if r.path == "/oauth/v1/token" {
            return token_resp("test-token");
        }
        Resp::json(200, r#"{"request_id":"r","status":"queued"}"#)
    })
    .await;
    let client = Client::builder(CLIENT_ID, pem_of(&key), &server.url)
        .user_agent_suffix("my-backend/1.0")
        .build()
        .unwrap();
    client.otp().send(&otp_req(), None).await.unwrap();
    client.otp().send(&otp_req(), None).await.unwrap();

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 3, "token must be cached");
    let token_req = &reqs[0];
    assert_eq!(token_req.method, "POST");
    assert_eq!(
        token_req.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(token_req.header("accept"), Some("application/json"));
    assert_eq!(
        token_req.header("user-agent"),
        Some(
            format!(
                "link-console-sdk-rust/{} my-backend/1.0",
                link_console_sdk::VERSION
            )
            .as_str()
        )
    );
    let form = token_req.form();
    assert_eq!(form["grant_type"], "client_credentials");
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    assert_eq!(form["client_id"], CLIENT_ID);
    assert_eq!(form["scope"], "otp");

    let assertion = &form["client_assertion"];
    let parts: Vec<&str> = assertion.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header_raw =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[0])
            .unwrap();
    assert_eq!(header_raw, br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let sig_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[2])
            .unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    public
        .verify_strict(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("assertion signature verifies with the public key");
    let claims = decode_segment(parts[1]);
    assert_eq!(claims["iss"], CLIENT_ID);
    assert_eq!(claims["sub"], CLIENT_ID);
    assert_eq!(claims["aud"], server.url.as_str());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let iat = claims["iat"].as_i64().unwrap();
    assert!((iat - now).abs() < 60);
    assert_eq!(claims["exp"].as_i64().unwrap(), iat + 300);
    let jti = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        claims["jti"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(jti.len(), 16);

    let product = &reqs[1];
    assert_eq!(product.path, "/sdk/v1/otp/send");
    assert_eq!(product.header("authorization"), Some("Bearer test-token"));
    assert_eq!(product.header("content-type"), Some("application/json"));
    assert_eq!(product.header("accept"), Some("application/json"));
    assert!(product.header("idempotency-key").is_some());
}

#[tokio::test]
async fn reminted_once_after_401() {
    let tokens = Arc::new(AtomicUsize::new(0));
    let auths = Arc::new(Mutex::new(Vec::<String>::new()));
    let (t, a) = (tokens.clone(), auths.clone());
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            let n = t.fetch_add(1, Ordering::SeqCst) + 1;
            return token_resp(&format!("token-{n}"));
        }
        let auth = r.header("authorization").unwrap_or("").to_owned();
        a.lock().unwrap().push(auth.clone());
        if auth == "Bearer token-1" {
            return Resp::json(
                401,
                r#"{"error":{"code":"INVALID_TOKEN","message":"expired"}}"#,
            );
        }
        Resp::json(200, r#"{"request_id":"r","status":"queued"}"#)
    })
    .await;
    let client = client_for(&server, ClientOptions::new().no_retries());
    client.otp().send(&otp_req(), None).await.unwrap();
    assert_eq!(tokens.load(Ordering::SeqCst), 2);
    assert_eq!(
        *auths.lock().unwrap(),
        vec!["Bearer token-1", "Bearer token-2"]
    );

    // A token endpoint that keeps returning the same token does not loop.
    let server = TestServer::start(|r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("same");
        }
        Resp::json(
            401,
            r#"{"error":{"code":"INVALID_TOKEN","message":"expired"}}"#,
        )
    })
    .await;
    let client = client_for(&server, ClientOptions::new().no_retries());
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(err.is_authentication());
}

#[tokio::test]
async fn token_endpoint_errors() {
    // 4xx from the token endpoint: authentication error, not retried.
    let tokens = Arc::new(AtomicUsize::new(0));
    let t = tokens.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            t.fetch_add(1, Ordering::SeqCst);
            return Resp::json(
                400,
                r#"{"error":"invalid_client","error_description":"unknown client"}"#,
            )
            .header("X-Request-Id", "tok-1");
        }
        Resp::json(200, "{}")
    })
    .await;
    let client = client_for(&server, ClientOptions::new().retry(fast_retry(2)));
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(err.is_authentication(), "{err:?}");
    let api = err.api_error().unwrap();
    assert_eq!(api.code.as_deref(), Some("INVALID_CLIENT"));
    assert_eq!(api.message, "unknown client");
    assert_eq!(api.request_id.as_deref(), Some("tok-1"));
    assert_eq!(tokens.load(Ordering::SeqCst), 1);

    // 5xx from the token endpoint: plain API error, retried.
    let tokens = Arc::new(AtomicUsize::new(0));
    let t = tokens.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            t.fetch_add(1, Ordering::SeqCst);
            return Resp::json(503, "");
        }
        Resp::json(200, "{}")
    })
    .await;
    let client = client_for(&server, ClientOptions::new().retry(fast_retry(2)));
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(matches!(err, Error::Api(_)), "{err:?}");
    assert_eq!(err.api_error().unwrap().message, "Service Unavailable");
    assert_eq!(tokens.load(Ordering::SeqCst), 3);

    // 2xx without access_token.
    let server = TestServer::start(|_| Resp::json(200, r#"{"token_type":"Bearer"}"#)).await;
    let client = client_for(&server, ClientOptions::new().no_retries());
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(err.is_authentication());
    assert!(err.to_string().contains("no access_token"));
}

#[tokio::test]
async fn short_lived_token_is_not_reused_past_expiry() {
    let now = Arc::new(Mutex::new(SystemTime::now()));
    let tokens = Arc::new(AtomicUsize::new(0));
    let t = tokens.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            t.fetch_add(1, Ordering::SeqCst);
            return Resp::json(200, r#"{"access_token":"t","expires_in":120}"#);
        }
        Resp::json(200, r#"{"status":"queued"}"#)
    })
    .await;
    let n = now.clone();
    let client = client_for(
        &server,
        ClientOptions::new().__clock(move || *n.lock().unwrap()),
    );
    client.otp().send(&otp_req(), None).await.unwrap();
    *now.lock().unwrap() += Duration::from_secs(89);
    client.otp().send(&otp_req(), None).await.unwrap();
    assert_eq!(tokens.load(Ordering::SeqCst), 1);
    // expires_in 120 minus the 30 s skew.
    *now.lock().unwrap() += Duration::from_secs(2);
    client.otp().send(&otp_req(), None).await.unwrap();
    assert_eq!(tokens.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn connection_errors_and_timeouts() {
    let url = closed_port_url().await;
    let client = Client::builder(CLIENT_ID, pem_of(&new_signing_key()), &url)
        .retry(fast_retry(1))
        .build()
        .unwrap();
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(err.is_connection(), "{err:?}");
    assert!(!err.is_timeout());

    let server = TestServer::start(|r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        Resp::json(200, "{}").delay(Duration::from_millis(500))
    })
    .await;
    let client = client_for(
        &server,
        ClientOptions::new()
            .timeout(Duration::from_millis(100))
            .no_retries(),
    );
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(err.is_timeout(), "{err:?}");
}

#[tokio::test]
async fn invalid_success_body_is_invalid_response() {
    let server = TestServer::start(|r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        Resp::json(200, r#"{"status": 42}"#)
    })
    .await;
    let client = client_for(&server, ClientOptions::new().no_retries());
    let err = client.otp().send(&otp_req(), None).await.unwrap_err();
    assert!(err.is_invalid_response(), "{err:?}");
    assert!(!err.to_string().contains("42"));
}

#[test]
fn client_is_send_sync_and_cheap_to_clone() {
    fn assert_traits<T: Send + Sync + Clone + 'static>() {}
    assert_traits::<Client>();
    assert_traits::<link_console_sdk::LoginClient>();
    fn assert_error<T: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<Error>();
}

/// `max_retries: u32::MAX` must neither overflow nor skip the request: it
/// is capped at `RetryConfig::MAX_RETRIES` and the first attempt is always
/// sent.
#[tokio::test]
async fn huge_max_retries_is_capped_and_always_sends() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        c.fetch_add(1, Ordering::SeqCst);
        Resp::json(
            503,
            r#"{"error":{"code":"UNAVAILABLE","message":"try later"}}"#,
        )
    })
    .await;
    let client = client_for(&server, ClientOptions::new().retry(fast_retry(u32::MAX)));
    let err = client
        .otp()
        .send(&otp_req(), Some("idem-1"))
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(503), "{err:?}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1 + RetryConfig::MAX_RETRIES as usize
    );

    // A success on the first attempt: exactly one request, no retries.
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp("t");
        }
        c.fetch_add(1, Ordering::SeqCst);
        Resp::json(
            200,
            r#"{"request_id":"r","phone":"+85251234567","status":"queued"}"#,
        )
    })
    .await;
    for max_retries in [u32::MAX, u32::MAX - 1, RetryConfig::MAX_RETRIES + 1] {
        let client = client_for(&server, ClientOptions::new().retry(fast_retry(max_retries)));
        let out = client.otp().send(&otp_req(), Some("idem-2")).await.unwrap();
        assert_eq!(out.status, "queued");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

/// A huge `expires_in` must not panic (release or debug): the cache lifetime
/// is clamped and the deadline arithmetic is checked.
#[tokio::test]
async fn huge_expires_in_does_not_panic() {
    for expires_in in ["9223372036854775807", "18446744073", "-9223372036854775808"] {
        let tokens = Arc::new(AtomicUsize::new(0));
        let t = tokens.clone();
        let body =
            format!(r#"{{"access_token":"t","token_type":"Bearer","expires_in":{expires_in}}}"#);
        let server = TestServer::start(move |r| {
            if r.path == "/oauth/v1/token" {
                t.fetch_add(1, Ordering::SeqCst);
                return Resp::json(200, body.clone());
            }
            Resp::json(
                200,
                r#"{"request_id":"r","phone":"+85251234567","status":"queued"}"#,
            )
        })
        .await;
        let client = client_for(&server, ClientOptions::new().no_retries());
        let out = tokio::spawn(async move {
            client.otp().send(&otp_req(), None).await?;
            client.otp().send(&otp_req(), None).await
        })
        .await
        .expect("the call must not panic");
        assert_eq!(out.unwrap().status, "queued", "expires_in={expires_in}");
        // Positive lifetimes are cached (clamped), non-positive ones are not.
        let expected = if expires_in.starts_with('-') { 2 } else { 1 };
        assert_eq!(
            tokens.load(Ordering::SeqCst),
            expected,
            "expires_in={expires_in}"
        );
    }

    // A clock near the end of representable time: the deadline overflows,
    // the token counts as expired and is minted again, without a panic.
    let far = [i64::MAX as u64 / 2, 1 << 40, 1 << 34]
        .into_iter()
        .find_map(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)))
        .unwrap();
    let server = TestServer::start(|r| {
        if r.path == "/oauth/v1/token" {
            return Resp::json(
                200,
                r#"{"access_token":"t","expires_in":9223372036854775807}"#,
            );
        }
        Resp::json(200, r#"{"status":"queued"}"#)
    })
    .await;
    let client = client_for(&server, ClientOptions::new().__clock(move || far));
    let out = tokio::spawn(async move { client.otp().send(&otp_req(), None).await })
        .await
        .expect("the call must not panic");
    assert_eq!(out.unwrap().status, "queued");
}

/// `Debug` of the public types never prints the private key or app token.
#[tokio::test]
async fn debug_output_never_contains_secrets() {
    let secret_token = "app-token-SECRET-0123456789";
    let server = TestServer::start(move |r| {
        if r.path == "/oauth/v1/token" {
            return token_resp(secret_token);
        }
        Resp::json(200, r#"{"status":"queued"}"#)
    })
    .await;
    let pem = pem_of(&new_signing_key());
    let pem_body: Vec<&str> = pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.is_empty())
        .collect();
    let check = |what: &str, out: String| {
        assert!(!out.contains("PRIVATE KEY"), "{what}: {out}");
        assert!(!out.contains(secret_token), "{what}: {out}");
        for line in &pem_body {
            assert!(!out.contains(line), "{what}: {out}");
        }
    };
    let builder = Client::builder(CLIENT_ID, pem.clone(), &server.url).no_retries();
    check("ClientBuilder", format!("{builder:?}"));
    check("ClientBuilder (pretty)", format!("{builder:#?}"));
    let client = builder.build().unwrap();
    client.otp().send(&otp_req(), None).await.unwrap();
    check("Client", format!("{client:?}"));
    check("Client (pretty)", format!("{client:#?}"));
    check("ClientOptions", format!("{:?}", ClientOptions::new()));
    check(
        "CredentialsInfo",
        format!("{:?}", client.credentials_info()),
    );

    let file = serde_json::json!({
        "type": "link_oauth_client",
        "client_id": CLIENT_ID,
        "private_key": pem,
        "api_base_url": server.url,
    })
    .to_string();
    let from_file = Client::from_json(file).unwrap();
    check("Client from key-file", format!("{from_file:#?}"));
}
