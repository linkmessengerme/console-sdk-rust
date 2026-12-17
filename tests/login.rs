mod common;

use common::*;
use ed25519_dalek::SigningKey;
use link_console_sdk::{device_trust, Error, LoginClient, LoginConfig};
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NOW: u64 = 1_791_792_000;

fn nonce() -> String {
    "n".repeat(43)
}

struct State {
    discovery: Value,
    jwks: Value,
    profile: Value,
    status: u16,
    calls: usize,
}

struct Fixture {
    issuer: String,
    base: String,
    key: Mutex<SigningKey>,
    state: Arc<Mutex<State>>,
    now: Arc<Mutex<SystemTime>>,
    client: LoginClient,
    _server: TestServer,
}

fn jwk(kid: &str, key: &SigningKey) -> Value {
    json!({"kid": kid, "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
           "x": b64(key.verifying_key().as_bytes())})
}

impl Fixture {
    async fn new() -> Fixture {
        let key = new_signing_key();
        let state = Arc::new(Mutex::new(State {
            discovery: Value::Null,
            jwks: json!({"keys": [jwk("key1", &key)]}),
            profile: json!({"sub": "user1", "name": "Test", "phone_number": "+85251234567"}),
            status: 200,
            calls: 0,
        }));
        let s = state.clone();
        let server = TestServer::start(move |r| {
            let mut st = s.lock().unwrap();
            st.calls += 1;
            assert_eq!(r.header("cookie"), None, "sent a cookie");
            let body = match r.path.as_str() {
                "/.well-known/openid-configuration" => st.discovery.clone(),
                "/oauth/v1/jwks.json" => st.jwks.clone(),
                "/oauth/v1/userinfo" => {
                    assert_eq!(r.header("authorization"), Some("Bearer user-access"));
                    st.profile.clone()
                }
                other => panic!("untrusted request {other}"),
            };
            if !r.path.ends_with("userinfo") {
                assert_eq!(
                    r.header("authorization"),
                    None,
                    "sent credentials to key source"
                );
            }
            Resp::json(st.status, body.to_string())
        })
        .await;
        let issuer = format!("http://localhost:{}", server.port);
        let base = server.url.clone();
        state.lock().unwrap().discovery = json!({
            "issuer": issuer,
            "jwks_uri": format!("{base}/oauth/v1/jwks.json"),
            "id_token_signing_alg_values_supported": ["EdDSA"],
        });
        let now = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(NOW)));
        let n = now.clone();
        let client = LoginClient::new(
            LoginConfig::new(issuer.clone(), ["ios-client", "android-client"])
                .api_base_url(base.clone())
                .__clock(move || *n.lock().unwrap()),
        )
        .unwrap();
        Fixture {
            issuer,
            base,
            key: Mutex::new(key),
            state,
            now,
            client,
            _server: server,
        }
    }

    fn calls(&self) -> usize {
        self.state.lock().unwrap().calls
    }

    fn now_unix(&self) -> i64 {
        self.now
            .lock()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn advance(&self, secs: u64) {
        *self.now.lock().unwrap() += Duration::from_secs(secs);
    }

    fn token(
        &self,
        change: impl FnOnce(&mut Map<String, Value>, &mut Map<String, Value>),
    ) -> String {
        let now = self.now_unix();
        let mut claims = json!({
            "iss": self.issuer, "sub": "user1", "aud": ["ios-client"], "azp": "ios-client",
            "nonce": nonce(), "iat": now, "exp": now + 300,
        })
        .as_object()
        .unwrap()
        .clone();
        let mut header = json!({"alg": "EdDSA", "typ": "JWT", "kid": "key1"})
            .as_object()
            .unwrap()
            .clone();
        change(&mut claims, &mut header);
        sign_jwt(&self.key.lock().unwrap(), &header, &claims)
    }
}

fn no_change(_: &mut Map<String, Value>, _: &mut Map<String, Value>) {}

#[tokio::test]
async fn verifies_id_token_and_subject_bound_user_info() {
    let f = Fixture::new().await;
    let raw = f.token(no_change);
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let client = f.client.clone();
        let raw = raw.clone();
        tasks.push(tokio::spawn(async move {
            client.verify_id_token(&raw, &nonce()).await
        }));
    }
    for t in tasks {
        let claims = t.await.unwrap().unwrap();
        assert_eq!(claims.subject, "user1");
        assert_eq!(claims.client_id, "ios-client");
        assert_eq!(claims.issuer, f.issuer);
        assert_eq!(claims.nonce, nonce());
        assert_eq!(claims.issued_at.unix_timestamp(), NOW as i64);
        assert_eq!(claims.expires_at.unix_timestamp(), NOW as i64 + 300);
        assert_eq!(claims.device_trust, "");
    }
    assert_eq!(f.calls(), 2, "expected one discovery + one JWKS fetch");

    let profile = f
        .client
        .get_user_info("user-access", Some("user1"))
        .await
        .unwrap();
    assert_eq!(profile.phone_number.as_deref(), Some("+85251234567"));
    assert_eq!(profile.phone_number_verified, None);
    f.state.lock().unwrap().profile = json!({"sub": "other"});
    let err = f
        .client
        .get_user_info("user-access", Some("user1"))
        .await
        .unwrap_err();
    assert!(err.is_invalid_response(), "{err:?}");
}

type Change = Box<dyn FnOnce(&mut Map<String, Value>, &mut Map<String, Value>)>;

#[tokio::test]
async fn rejects_invalid_claims_before_network() {
    let cases: Vec<(&str, Change)> = vec![
        (
            "issuer",
            Box::new(|p, _| {
                p.insert("iss".into(), json!("https://evil.test"));
            }),
        ),
        (
            "audience",
            Box::new(|p, _| {
                p.insert("aud".into(), json!("other-client"));
            }),
        ),
        (
            "multiple audiences",
            Box::new(|p, _| {
                p.insert("aud".into(), json!(["ios-client", "android-client"]));
            }),
        ),
        (
            "non-string audience",
            Box::new(|p, _| {
                p.insert("aud".into(), json!([7]));
            }),
        ),
        (
            "authorized party",
            Box::new(|p, _| {
                p.insert("azp".into(), json!("android-client"));
            }),
        ),
        (
            "missing azp",
            Box::new(|p, _| {
                p.remove("azp");
            }),
        ),
        (
            "missing subject",
            Box::new(|p, _| {
                p.remove("sub");
            }),
        ),
        (
            "long subject",
            Box::new(|p, _| {
                p.insert("sub".into(), json!("s".repeat(256)));
            }),
        ),
        (
            "nonce",
            Box::new(|p, _| {
                p.insert("nonce".into(), json!("x".repeat(43)));
            }),
        ),
        (
            "refresh token",
            Box::new(|p, _| {
                p.remove("nonce");
            }),
        ),
        (
            "access token",
            Box::new(|p, _| {
                p.insert("token_use".into(), json!("access"));
            }),
        ),
        (
            "expired",
            Box::new(|p, _| {
                p.insert("iat".into(), json!(1_791_791_600));
                p.insert("exp".into(), json!(1_791_791_900));
            }),
        ),
        (
            "future",
            Box::new(|p, _| {
                p.insert("iat".into(), json!(1_791_792_100));
            }),
        ),
        (
            "missing expiration",
            Box::new(|p, _| {
                p.remove("exp");
            }),
        ),
        (
            "fractional time",
            Box::new(|p, _| {
                p.insert("iat".into(), json!(1_791_792_000.5));
            }),
        ),
        (
            "string time",
            Box::new(|p, _| {
                p.insert("iat".into(), json!("1791792000"));
            }),
        ),
        (
            "unsafe expiration",
            Box::new(|p, _| {
                p.insert("exp".into(), json!(9_007_199_254_740_992i64));
            }),
        ),
        (
            "not before",
            Box::new(|p, _| {
                p.insert("nbf".into(), json!(1_791_792_100));
            }),
        ),
        (
            "negative not before",
            Box::new(|p, _| {
                p.insert("nbf".into(), json!(-1));
            }),
        ),
        (
            "jku",
            Box::new(|_, h| {
                h.insert("jku".into(), json!("https://evil.test/keys"));
            }),
        ),
        (
            "critical",
            Box::new(|_, h| {
                h.insert("crit".into(), json!([]));
            }),
        ),
        (
            "embedded jwk",
            Box::new(|_, h| {
                h.insert("jwk".into(), json!({}));
            }),
        ),
        (
            "wrong type",
            Box::new(|_, h| {
                h.insert("typ".into(), json!("at+jwt"));
            }),
        ),
        (
            "wrong alg",
            Box::new(|_, h| {
                h.insert("alg".into(), json!("RS256"));
            }),
        ),
        (
            "missing kid",
            Box::new(|_, h| {
                h.remove("kid");
            }),
        ),
        (
            "long kid",
            Box::new(|_, h| {
                h.insert("kid".into(), json!("k".repeat(129)));
            }),
        ),
    ];
    for (name, change) in cases {
        let f = Fixture::new().await;
        let raw = f.token(change);
        let err = f.client.verify_id_token(&raw, &nonce()).await.unwrap_err();
        assert!(matches!(err, Error::InvalidIdToken), "{name}: {err:?}");
        assert_eq!(f.calls(), 0, "{name}: invalid claims fetched keys");
    }
}

#[tokio::test]
async fn cryptography_and_cache_rotation() {
    let f = Fixture::new().await;
    f.client
        .verify_id_token(&f.token(no_change), &nonce())
        .await
        .unwrap();

    // Same kid, different signer: signature fails.
    let other = new_signing_key();
    *f.key.lock().unwrap() = other.clone();
    let err = f
        .client
        .verify_id_token(&f.token(no_change), &nonce())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidIdToken), "{err:?}");

    // Rotated key: unknown kid is refetched at most once per 30 s.
    f.state.lock().unwrap().jwks = json!({"keys": [jwk("key2", &other)]});
    let kid2 = |_: &mut Map<String, Value>, h: &mut Map<String, Value>| {
        h.insert("kid".into(), json!("key2"));
    };
    let new_token = f.token(kid2);
    for _ in 0..10 {
        let err = f
            .client
            .verify_id_token(&new_token, &nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidIdToken), "{err:?}");
    }
    assert_eq!(f.calls(), 2, "unknown kid bypassed cooldown");
    f.advance(31);
    f.client
        .verify_id_token(&f.token(kid2), &nonce())
        .await
        .unwrap();
    assert_eq!(f.calls(), 4, "keys did not rotate");

    // Expired cache and a failing key source.
    f.advance(301);
    f.state.lock().unwrap().status = 503;
    let err = f
        .client
        .verify_id_token(&f.token(kid2), &nonce())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginKeySource), "{err:?}");
    // Within one second of a failure the source is not asked again.
    let calls = f.calls();
    let err = f
        .client
        .verify_id_token(&f.token(kid2), &nonce())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginKeySource), "{err:?}");
    assert_eq!(f.calls(), calls);
    f.state.lock().unwrap().status = 200;
    f.advance(2);
    f.client
        .verify_id_token(&f.token(kid2), &nonce())
        .await
        .unwrap();
}

#[tokio::test]
async fn untrusted_key_source_and_inputs() {
    type Mutate = Box<dyn FnOnce(&mut State)>;
    let mutations: Vec<(&str, Mutate)> = vec![
        (
            "issuer",
            Box::new(|s| s.discovery["issuer"] = json!("https://other.test")),
        ),
        (
            "jwks_uri",
            Box::new(|s| s.discovery["jwks_uri"] = json!("https://other.test/keys")),
        ),
        (
            "alg",
            Box::new(|s| s.discovery["id_token_signing_alg_values_supported"] = json!(["RS256"])),
        ),
        ("redirect", Box::new(|s| s.status = 302)),
        (
            "duplicate kid",
            Box::new(|s| {
                let k = s.jwks["keys"][0].clone();
                s.jwks["keys"].as_array_mut().unwrap().push(k);
            }),
        ),
        (
            "private part",
            Box::new(|s| s.jwks["keys"][0]["d"] = json!("private")),
        ),
        ("bad x", Box::new(|s| s.jwks["keys"][0]["x"] = json!("bad"))),
        (
            "key_ops",
            Box::new(|s| s.jwks["keys"][0]["key_ops"] = json!(["sign"])),
        ),
        ("kty", Box::new(|s| s.jwks["keys"][0]["kty"] = json!("RSA"))),
        ("no keys", Box::new(|s| s.jwks = json!({"keys": []}))),
        ("not an object", Box::new(|s| s.jwks = json!([1, 2]))),
    ];
    for (name, mutate) in mutations {
        let f = Fixture::new().await;
        mutate(&mut f.state.lock().unwrap());
        let err = f
            .client
            .verify_id_token(&f.token(no_change), &nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LoginKeySource), "{name}: {err:?}");
    }

    // key_ops ["verify"] is accepted.
    let f = Fixture::new().await;
    f.state.lock().unwrap().jwks["keys"][0]["key_ops"] = json!(["verify"]);
    f.client
        .verify_id_token(&f.token(no_change), &nonce())
        .await
        .unwrap();

    let f = Fixture::new().await;
    for raw in [
        "",
        "opaque-access",
        "a".repeat(8193).as_str(),
        "eyJhbGciOiJub25lIn0.e30.eA",
        "a.b.c.d",
        "a..c",
    ] {
        let err = f.client.verify_id_token(raw, &nonce()).await.unwrap_err();
        assert!(matches!(err, Error::InvalidIdToken), "{raw:.20}: {err:?}");
    }
    for bad_nonce in [
        "",
        "short",
        &"n".repeat(257),
        &format!("{}!", "n".repeat(40)),
    ] {
        let err = f
            .client
            .verify_id_token(&f.token(no_change), bad_nonce)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidIdToken));
    }
    assert_eq!(f.calls(), 0, "invalid input made a request");

    for origin in [
        "",
        "http://public.test",
        "https://user:pass@example.test",
        "https://issuer.example.test/path",
        "https://issuer.example.test/",
        "https://issuer.example.test?",
    ] {
        let err = LoginClient::new(LoginConfig::new(origin, ["ios-client"])).unwrap_err();
        assert!(
            matches!(err, Error::InvalidLoginConfig),
            "accepted {origin}"
        );
    }
    let base_err = LoginClient::new(
        LoginConfig::new("https://issuer.example.test", ["ios-client"])
            .api_base_url("http://public.test"),
    )
    .unwrap_err();
    assert!(matches!(base_err, Error::InvalidLoginConfig));
    let empty: [&str; 0] = [];
    for ids in [
        empty.to_vec(),
        vec![""],
        vec![" ios-client"],
        vec!["x"; 33],
        vec!["c".repeat(41).leak() as &str],
    ] {
        let err =
            LoginClient::new(LoginConfig::new("https://issuer.example.test", ids)).unwrap_err();
        assert!(matches!(err, Error::InvalidLoginConfig));
    }
    LoginClient::new(LoginConfig::new(
        "https://issuer.example.test",
        ["ios-client"],
    ))
    .unwrap();
    let _ = &f.base;
}

#[tokio::test]
async fn device_trust_is_optional_and_never_rejects_a_token() {
    let cases: Vec<(Option<Value>, &str)> = vec![
        (Some(json!("verified")), device_trust::VERIFIED),
        (Some(json!("unlocked")), device_trust::UNLOCKED),
        (Some(json!("mismatch")), device_trust::MISMATCH),
        (Some(json!("none")), device_trust::NONE),
        (Some(json!("a_later_level")), "a_later_level"),
        (None, ""),
        (Some(json!(7)), ""),
        (Some(json!(true)), ""),
        (Some(json!(null)), ""),
        (Some(json!({"level": "verified"})), ""),
        (Some(json!("Not A Level")), ""),
        (Some(json!("")), ""),
        (Some(json!("a".repeat(33))), ""),
    ];
    let f = Fixture::new().await;
    for (claim, want) in cases {
        let c = claim.clone();
        let raw = f.token(move |p, _| {
            if let Some(v) = c {
                p.insert("device_trust".into(), v);
            }
            // Claims this SDK version does not know are ignored.
            p.insert("some_future_claim".into(), json!({"version": 2}));
        });
        let claims = f
            .client
            .verify_id_token(&raw, &nonce())
            .await
            .unwrap_or_else(|e| panic!("device_trust {claim:?}: {e:?}"));
        assert_eq!(claims.device_trust, want, "device_trust {claim:?}");
        assert_eq!(claims.subject, "user1");
    }
}
