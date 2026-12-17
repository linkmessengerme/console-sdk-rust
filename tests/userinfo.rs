mod common;

use common::*;
use link_console_sdk::otp::SendRequest;
use link_console_sdk::{Client, ClientOptions, Error};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn mini_token() -> String {
    format!("ma_{}", "x".repeat(43))
}

fn client(base: &str) -> Client {
    Client::builder(CLIENT_ID, pem_of(&new_signing_key()), base)
        .build()
        .unwrap()
}

#[tokio::test]
async fn products_use_user_bearer_and_fresh_fields() {
    let calls = Arc::new(Mutex::new(Vec::<Req>::new()));
    let c = calls.clone();
    let server = TestServer::start(move |r| {
        let mut calls = c.lock().unwrap();
        calls.push(r);
        let resp = match calls.len() {
            1 => Resp::json(200, r#"{"sub":"u1","name":"Alex","preferred_username":"alex","picture":"https://img.example.test/a","phone_number":"+85251234567","phone_number_verified":false}"#),
            2 => Resp::json(200, r#"{"sub":"u1","profile":{"name":"Alex","username":"alex","avatar_url":"https://img.example.test/a"},"phone_number":"+85251234567"}"#),
            _ => Resp::json(200, r#"{"sub":"u1","phone_number_verified":true}"#),
        };
        // A cookie set by the server must never come back.
        resp.header("Set-Cookie", "session=unrelated; Path=/")
    })
    .await;
    let c = client(&server.url);
    let login = c
        .login()
        .get_user_info("user-token", Some("u1"))
        .await
        .unwrap();
    assert_eq!(login.name.as_deref(), Some("Alex"));
    assert_eq!(login.preferred_username.as_deref(), Some("alex"));
    assert!(login.picture.is_some());
    assert_eq!(login.phone_number.as_deref(), Some("+85251234567"));
    assert_eq!(login.phone_number_verified, Some(false));

    let mini = c
        .mini_apps()
        .get_user_info(&mini_token(), Some("u1"))
        .await
        .unwrap();
    let profile = mini.profile.unwrap();
    assert!(profile.avatar_url.is_some());
    assert_eq!(mini.phone_number.as_deref(), Some("+85251234567"));
    assert_eq!(mini.phone_number_verified, None);

    let fresh = c.login().get_user_info("user-token", None).await.unwrap();
    assert_eq!(fresh.phone_number, None);
    assert_eq!(
        fresh.phone_number_verified, None,
        "verified flag without phone is dropped"
    );
    assert_eq!(fresh.name, None);

    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    for (i, r) in calls.iter().enumerate() {
        assert_eq!(r.method, "GET");
        assert!(r.query.is_none() && r.body.is_empty());
        assert_eq!(r.header("cookie"), None);
        assert_eq!(r.header("cache-control"), Some("no-store"));
        assert_eq!(r.header("accept"), Some("application/json"));
        let (path, bearer) = if i == 1 {
            ("/miniapps/v1/userinfo", format!("Bearer {}", mini_token()))
        } else {
            ("/oauth/v1/userinfo", "Bearer user-token".to_owned())
        };
        assert_eq!(r.path, path);
        assert_eq!(r.header("authorization"), Some(bearer.as_str()));
    }
}

#[tokio::test]
async fn concurrent_users_do_not_change_otp_token() {
    let token_calls = Arc::new(AtomicUsize::new(0));
    let t = token_calls.clone();
    let server = TestServer::start(move |r| match r.path.as_str() {
        "/oauth/v1/token" => {
            t.fetch_add(1, Ordering::SeqCst);
            token_resp("app-token")
        }
        "/sdk/v1/otp/send" => {
            assert_eq!(r.header("authorization"), Some("Bearer app-token"));
            Resp::json(
                200,
                r#"{"request_id":"r1","phone":"+85251234567","status":"queued"}"#,
            )
        }
        _ => {
            let sub = r
                .header("authorization")
                .unwrap()
                .trim_start_matches("Bearer ");
            Resp::json(200, format!(r#"{{"sub":"{sub}"}}"#))
        }
    })
    .await;
    let c = client(&server.url);
    let send = || async {
        c.otp()
            .send(&SendRequest::new("+85251234567", "123456"), None)
            .await
            .unwrap();
    };
    send().await;
    let (alice, bob) = (c.login(), c.login());
    let (a, b) = tokio::join!(
        alice.get_user_info("alice", Some("alice")),
        bob.get_user_info("bob", Some("bob")),
    );
    assert_eq!(a.unwrap().sub, "alice");
    assert_eq!(b.unwrap().sub, "bob");
    send().await;
    assert_eq!(token_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_failure_is_sanitized_and_never_retried() {
    for status in [401u16, 403, 429, 503, 302] {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let server = TestServer::start(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            Resp::json(status, "secret-token +85251234567")
                .header("Location", "https://elsewhere.example.test/")
        })
        .await;
        let err = client(&server.url)
            .login()
            .get_user_info("secret-token", None)
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(status), "{err:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        match status {
            401 => {
                assert!(err.is_authentication());
                assert_eq!(
                    err.api_error().unwrap().code.as_deref(),
                    Some("INVALID_TOKEN")
                );
            }
            403 => {
                assert!(err.is_authentication());
                assert_eq!(
                    err.api_error().unwrap().code.as_deref(),
                    Some("INSUFFICIENT_SCOPE")
                );
            }
            429 => assert!(err.is_rate_limit()),
            _ => assert!(matches!(err, Error::Api(_))),
        }
        let text = format!("{err} {err:?}");
        assert!(
            !text.contains("secret-token") && !text.contains("+85251234567"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn rejects_bad_responses() {
    let big = format!(r#"{{"sub":"u1","extra":"{}"}}"#, "x".repeat(64 * 1024));
    let bodies: Vec<Vec<u8>> = vec![
        br#"{}"#.to_vec(),
        b"null".to_vec(),
        b"[]".to_vec(),
        br#"["u1"]"#.to_vec(),
        br#"{"sub":123}"#.to_vec(),
        br#"{"sub":"other"}"#.to_vec(),
        br#"{"sub":"u1","name":{}}"#.to_vec(),
        br#"{"sub":"u1","phone_number":123}"#.to_vec(),
        br#"{"sub":"u1","phone_number":"85251234567"}"#.to_vec(),
        br#"{"sub":"u1","phone_number_verified":"true"}"#.to_vec(),
        b"not-json".to_vec(),
        b"\xff".to_vec(),
        big.into_bytes(),
    ];
    for body in bodies {
        let len = body.len();
        let server =
            TestServer::start(move |_| Resp::raw(200, "application/json", body.clone())).await;
        let err = client(&server.url)
            .login()
            .get_user_info("token", Some("u1"))
            .await
            .unwrap_err();
        assert!(err.is_invalid_response(), "length {len}: {err:?}");
    }
    for body in [
        r#"{"sub":"u1","profile":[]}"#,
        r#"{"sub":"u1","profile":{"avatar_url":123}}"#,
    ] {
        let server = TestServer::start(move |_| Resp::json(200, body)).await;
        let err = client(&server.url)
            .mini_apps()
            .get_user_info(&mini_token(), None)
            .await
            .unwrap_err();
        assert!(err.is_invalid_response(), "{body}: {err:?}");
    }
    // Wrong content type; declared length over the 64 KiB limit.
    let server =
        TestServer::start(|_| Resp::raw(200, "text/html", br#"{"sub":"u1"}"#.to_vec())).await;
    let err = client(&server.url)
        .login()
        .get_user_info("token", None)
        .await
        .unwrap_err();
    assert!(err.is_invalid_response());
    let server = TestServer::start(|_| {
        let mut body = br#"{"sub":"u1"}"#.to_vec();
        body.resize(65537, b' ');
        Resp::raw(200, "application/json; charset=utf-8", body)
    })
    .await;
    let err = client(&server.url)
        .login()
        .get_user_info("token", None)
        .await
        .unwrap_err();
    assert!(err.is_invalid_response());
    // Parameters and case in the media type are accepted.
    let server = TestServer::start(|_| {
        Resp::raw(
            200,
            "Application/JSON; charset=utf-8",
            br#"{"sub":"u1"}"#.to_vec(),
        )
    })
    .await;
    client(&server.url)
        .login()
        .get_user_info("token", None)
        .await
        .unwrap();
}

#[tokio::test]
async fn validates_input_before_io() {
    let url = closed_port_url().await;
    let c = client(&url);
    for token in [
        "",
        "Bearer token",
        "token\r\nHeader: value",
        "x".repeat(8193).as_str(),
    ] {
        let err = c.login().get_user_info(token, None).await.unwrap_err();
        assert!(err.is_validation(), "{err:?}");
        assert!(err.to_string().contains("access token"));
    }
    let err = c
        .mini_apps()
        .get_user_info("oauth-token", None)
        .await
        .unwrap_err();
    assert!(err.is_validation());
    let err = c
        .login()
        .get_user_info("token", Some(""))
        .await
        .unwrap_err();
    assert!(err.is_validation() && err.to_string().contains("expected subject"));
    let long = "s".repeat(256);
    let err = c
        .login()
        .get_user_info("token", Some(&long))
        .await
        .unwrap_err();
    assert!(err.is_validation());
    for base in [
        "http://api.example.test",
        "https://user:password@api.example.test",
        "https://api.example.test/prefix",
        "https://api.example.test?key=secret",
    ] {
        let err = client(base)
            .login()
            .get_user_info("token", None)
            .await
            .unwrap_err();
        assert!(err.is_config(), "{base}: {err:?}");
        assert!(err.to_string().contains("trusted HTTPS API origin"));
    }
}

#[tokio::test]
async fn network_failure_and_timeout_are_sanitized() {
    let url = closed_port_url().await;
    let err = client(&url)
        .login()
        .get_user_info("secret-token", None)
        .await
        .unwrap_err();
    assert!(err.is_connection(), "{err:?}");
    let text = format!("{err} {err:?}");
    assert!(!text.contains("secret-token"));
    assert!(std::error::Error::source(&err).is_none() || !text.contains("127.0.0.1"));

    let server =
        TestServer::start(|_| Resp::json(200, r#"{"sub":"u1"}"#).delay(Duration::from_millis(500)))
            .await;
    let c = Client::builder(CLIENT_ID, pem_of(&new_signing_key()), &server.url)
        .options(ClientOptions::new().timeout(Duration::from_millis(50)))
        .build()
        .unwrap();
    let err = c.login().get_user_info("token", None).await.unwrap_err();
    assert!(err.is_timeout(), "{err:?}");
}
