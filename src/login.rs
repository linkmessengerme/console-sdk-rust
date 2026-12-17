//! Login with Link on your own backend: ID token verification and UserInfo
//! without an app private key.

use crate::client::default_http_client;
use crate::error::{Error, Result};
use crate::options::{system_clock, Clock};
use crate::transport::header_string;
use crate::userinfo::{decode_object, is_loopback, LoginService, LoginUserInfo, UserInfoCore};
use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use reqwest::header::{ACCEPT, CONTENT_TYPE, USER_AGENT};
use reqwest::Url;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

/// Device trust levels of [`IdTokenClaims::device_trust`].
pub mod device_trust {
    /// The genuine app on a genuine device.
    pub const VERIFIED: &str = "verified";
    /// A hardware key on a device whose system cannot be trusted (unlocked
    /// bootloader). Android only.
    pub const UNLOCKED: &str = "unlocked";
    /// A genuine attestation of a different app.
    pub const MISMATCH: &str = "mismatch";
    /// Nothing is known about the device (old OS, emulator, older mobile SDK).
    pub const NONE: &str = "none";
}

const MAX_TIMEOUT: Duration = Duration::from_secs(5);
const KEYS_TTL: Duration = Duration::from_secs(300);
const REFETCH_AFTER_SUCCESS: Duration = Duration::from_secs(30);
const REFETCH_AFTER_FAILURE: Duration = Duration::from_secs(1);
const MAX_PUBLIC_JSON: usize = 64 * 1024;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const LEEWAY: i64 = 30;

/// Lenient base64url (no padding, trailing bits allowed), as JWT parsers decode segments.
const JWT_B64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Strict base64url for JWK `x`.
const STRICT_B64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Trusted server configuration for [`LoginClient`] (never values from an
/// incoming JWT).
#[derive(Clone, Default)]
pub struct LoginConfig {
    /// Login issuer origin, for example `https://api-sdk.linkmessenger.me`
    /// (no trailing slash).
    pub issuer: String,
    /// Optional regional API origin; defaults to `issuer`.
    pub api_base_url: Option<String>,
    /// Your Login client ids (iOS/Android/Web): 1-32 ids of 1-40 characters.
    pub client_ids: Vec<String>,
    /// Optional HTTP client; build it with `redirect(Policy::none())`.
    pub http_client: Option<reqwest::Client>,
    /// Request timeout, capped at (and defaulting to) 5 seconds.
    pub timeout: Option<Duration>,
    clock: Option<Clock>,
}

impl fmt::Debug for LoginConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginConfig")
            .field("issuer", &self.issuer)
            .field("api_base_url", &self.api_base_url)
            .field("client_ids", &self.client_ids)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl LoginConfig {
    /// Configuration for `issuer` and your Login client ids.
    pub fn new<I, S>(issuer: impl Into<String>, client_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        LoginConfig {
            issuer: issuer.into(),
            client_ids: client_ids.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Sets the regional API origin.
    pub fn api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = Some(api_base_url.into());
        self
    }

    /// Uses your own HTTP client.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Sets the request timeout (capped at 5 s).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Test hook: replaces the wall clock. Not part of the stable API.
    #[doc(hidden)]
    pub fn __clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }
}

/// Verified identity from a Login ID token (not permission to read phone data).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdTokenClaims {
    /// `iss`.
    pub issuer: String,
    /// `sub`: map `(issuer, subject)` to your account.
    pub subject: String,
    /// The Login client id (`aud` = `azp`).
    pub client_id: String,
    /// `nonce`.
    pub nonce: String,
    /// `iat`.
    pub issued_at: OffsetDateTime,
    /// `exp`.
    pub expires_at: OffsetDateTime,
    /// Link's view of the signing-in device (see [`device_trust`]), from the
    /// `device_trust` claim; empty while device attestation is off. A value
    /// this SDK version does not know is passed through; a malformed claim is
    /// empty and never rejects the token.
    pub device_trust: String,
}

#[derive(Default)]
struct KeyState {
    keys: HashMap<String, VerifyingKey>,
    expires: Option<SystemTime>,
    next_fetch: Option<SystemTime>,
    last_failed: bool,
}

struct LoginInner {
    issuer: String,
    base: String,
    clients: HashSet<String>,
    http: reqwest::Client,
    timeout: Duration,
    clock: Clock,
    user_agent: String,
    state: Mutex<KeyState>,
    load_lock: tokio::sync::Mutex<()>,
    login: LoginService,
}

/// Verifies Link Login ID tokens and reads UserInfo without an app private
/// key. Cheap to clone; reuse one instance to share its signing-key cache.
///
/// ```no_run
/// # async fn run(id_token: &str, saved_nonce: &str, access_token: &str) -> Result<(), link_console_sdk::Error> {
/// use link_console_sdk::{LoginClient, LoginConfig};
///
/// let login = LoginClient::new(LoginConfig::new(
///     "https://api-sdk.linkmessenger.me",
///     ["YOUR_IOS_LOGIN_CLIENT_ID", "YOUR_ANDROID_LOGIN_CLIENT_ID"],
/// ))?;
/// let identity = login.verify_id_token(id_token, saved_nonce).await?;
/// let profile = login
///     .get_user_info(access_token, Some(&identity.subject))
///     .await?;
/// # let _ = profile; Ok(()) }
/// ```
#[derive(Clone)]
pub struct LoginClient {
    inner: Arc<LoginInner>,
}

impl fmt::Debug for LoginClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginClient")
            .field("issuer", &self.inner.issuer)
            .field("api_base_url", &self.inner.base)
            .finish_non_exhaustive()
    }
}

/// Validates a trusted origin and returns it without a trailing slash.
fn login_origin(raw: &str) -> Result<String> {
    let bad = || Error::InvalidLoginConfig;
    let lower = raw.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://"))
        || raw.contains(['\\', ' ', '\t', '\r', '\n', '?', '#'])
    {
        return Err(bad());
    }
    let u = Url::parse(raw).map_err(|_| bad())?;
    if u.host_str().unwrap_or("").is_empty()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.path() != "/"
    {
        return Err(bad());
    }
    // Reject a path the URL parser would normalize away (`/.`, `/%2e`).
    let after_scheme = &raw[raw.find("://").map_or(0, |i| i + 3)..];
    if let Some(slash) = after_scheme.find('/') {
        if &after_scheme[slash..] != "/" {
            return Err(bad());
        }
    }
    let secure = u.scheme() == "https" || (u.scheme() == "http" && is_loopback(&u));
    if !secure {
        return Err(bad());
    }
    Ok(raw.strip_suffix('/').unwrap_or(raw).to_owned())
}

fn unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// `t + d`, or `t` when the sum is not representable (never panics).
fn add_or_now(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).unwrap_or(t)
}

/// Locks the key cache; a poisoned lock still holds a consistent cache.
fn lock_state(m: &Mutex<KeyState>) -> std::sync::MutexGuard<'_, KeyState> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn is_b64url_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn valid_nonce(nonce: &str) -> bool {
    (32..=256).contains(&nonce.len()) && is_b64url_segment(nonce)
}

fn valid_device_trust(v: &str) -> bool {
    (1..=32).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

fn decode_json_object(segment: &str) -> Option<Map<String, Value>> {
    let bytes = JWT_B64.decode(segment).ok()?;
    match serde_json::from_slice::<Value>(&bytes).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

fn int_claim(v: Option<&Value>) -> Option<i64> {
    v?.as_i64()
}

impl LoginClient {
    /// Validates the configuration. Issuer and API origin must be HTTPS
    /// (HTTP only on loopback) with no path, query, credentials or fragment;
    /// the issuer must not end with `/`.
    pub fn new(config: LoginConfig) -> Result<Self> {
        let issuer = login_origin(&config.issuer)?;
        if issuer != config.issuer {
            return Err(Error::InvalidLoginConfig);
        }
        let base_raw = config
            .api_base_url
            .clone()
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| issuer.clone());
        let base = login_origin(&base_raw)?;
        if config.client_ids.is_empty() || config.client_ids.len() > 32 {
            return Err(Error::InvalidLoginConfig);
        }
        let mut clients = HashSet::new();
        for id in &config.client_ids {
            if id.is_empty() || id.len() > 40 || id.trim() != id {
                return Err(Error::InvalidLoginConfig);
            }
            clients.insert(id.clone());
        }
        let http = match config.http_client {
            Some(c) => c,
            None => default_http_client().map_err(|_| Error::InvalidLoginConfig)?,
        };
        let timeout = config
            .timeout
            .filter(|t| !t.is_zero())
            .map_or(MAX_TIMEOUT, |t| t.min(MAX_TIMEOUT));
        let user_agent = format!("link-console-sdk-rust/{}", crate::VERSION);
        let login = LoginService {
            core: UserInfoCore {
                http: http.clone(),
                base_url: base.clone(),
                user_agent: user_agent.clone(),
                timeout: Some(timeout),
            },
        };
        Ok(LoginClient {
            inner: Arc::new(LoginInner {
                issuer,
                base,
                clients,
                http,
                timeout,
                clock: config.clock.unwrap_or_else(system_clock),
                user_agent,
                state: Mutex::new(KeyState::default()),
                load_lock: tokio::sync::Mutex::new(()),
                login,
            }),
        })
    }

    /// Reads fresh UserInfo with a Login access token; see
    /// [`LoginService::get_user_info`].
    pub async fn get_user_info(
        &self,
        access_token: &str,
        expected_subject: Option<&str>,
    ) -> Result<LoginUserInfo> {
        self.inner
            .login
            .get_user_info(access_token, expected_subject)
            .await
    }

    /// Verifies a Login ID token against the nonce your backend saved BEFORE
    /// sign-in. It does not consume the nonce: atomically consume your login
    /// challenge once. Access tokens and refreshed ID tokens without a nonce
    /// are rejected.
    ///
    /// Checks: EdDSA signature and `kid`, issuer, exactly one allowed audience
    /// with matching `azp`, subject, `iat`/`exp`/optional `nbf` with a
    /// 30-second tolerance, nonce (constant time) and no `token_use`. Claims
    /// are checked before any network request.
    pub async fn verify_id_token(&self, raw: &str, expected_nonce: &str) -> Result<IdTokenClaims> {
        let invalid = || Error::InvalidIdToken;
        if raw.len() > 8192 || !valid_nonce(expected_nonce) {
            return Err(invalid());
        }
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() != 3 || !parts.iter().all(|p| is_b64url_segment(p)) {
            return Err(invalid());
        }
        let header = decode_json_object(parts[0]).ok_or_else(invalid)?;
        let claims = decode_json_object(parts[1]).ok_or_else(invalid)?;
        let kid = match header.get("kid") {
            Some(Value::String(k)) if !k.is_empty() && k.len() <= 128 => k.clone(),
            _ => return Err(invalid()),
        };
        if header.get("alg").and_then(Value::as_str) != Some("EdDSA")
            || header.get("typ").and_then(Value::as_str) != Some("JWT")
        {
            return Err(invalid());
        }
        for field in ["crit", "b64", "jku", "jwk", "x5u", "x5c"] {
            if header.contains_key(field) {
                return Err(invalid());
            }
        }
        // Reject wrong-purpose, issuer or nonce inputs before network requests.
        self.identity(&claims, expected_nonce)?;
        let key = self.key(&kid).await?;
        let signature_bytes = JWT_B64.decode(parts[2]).map_err(|_| invalid())?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|_| invalid())?;
        let signing_input = &raw[..parts[0].len() + 1 + parts[1].len()];
        key.verify_strict(signing_input.as_bytes(), &signature)
            .map_err(|_| invalid())?;
        self.identity(&claims, expected_nonce)
    }

    fn identity(&self, m: &Map<String, Value>, nonce: &str) -> Result<IdTokenClaims> {
        let invalid = || Error::InvalidIdToken;
        let s = |name: &str| m.get(name).and_then(Value::as_str).unwrap_or("");
        let (issuer, sub, azp, actual_nonce) = (s("iss"), s("sub"), s("azp"), s("nonce"));
        let aud: Vec<&str> = match m.get("aud") {
            Some(Value::String(a)) => vec![a.as_str()],
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.as_str().ok_or_else(invalid)?);
                }
                out
            }
            Some(Value::Null) | None => Vec::new(),
            Some(_) => return Err(invalid()),
        };
        if aud.len() != 1
            || !self.inner.clients.contains(aud[0])
            || azp != aud[0]
            || issuer != self.inner.issuer
            || sub.is_empty()
            || sub.len() > 255
            || !constant_time_eq(actual_nonce.as_bytes(), nonce.as_bytes())
            || m.contains_key("token_use")
        {
            return Err(invalid());
        }
        let now = unix((self.inner.clock)());
        let (Some(iat), Some(exp)) = (int_claim(m.get("iat")), int_claim(m.get("exp"))) else {
            return Err(invalid());
        };
        if iat <= 0
            || exp <= iat
            || exp > MAX_SAFE_INTEGER
            || iat > now.saturating_add(LEEWAY)
            || exp <= now.saturating_sub(LEEWAY)
        {
            return Err(invalid());
        }
        if let Some(nbf) = m.get("nbf") {
            match int_claim(Some(nbf)) {
                Some(v) if v >= 0 && v <= now.saturating_add(LEEWAY) => {}
                _ => return Err(invalid()),
            }
        }
        let trust = m
            .get("device_trust")
            .and_then(Value::as_str)
            .filter(|v| valid_device_trust(v))
            .unwrap_or("");
        Ok(IdTokenClaims {
            issuer: issuer.to_owned(),
            subject: sub.to_owned(),
            client_id: aud[0].to_owned(),
            nonce: actual_nonce.to_owned(),
            issued_at: OffsetDateTime::from_unix_timestamp(iat).map_err(|_| invalid())?,
            expires_at: OffsetDateTime::from_unix_timestamp(exp).map_err(|_| invalid())?,
            device_trust: trust.to_owned(),
        })
    }

    /// Cached signing key lookup with coalesced loads and refetch limits.
    async fn key(&self, kid: &str) -> Result<VerifyingKey> {
        enum Step {
            Hit(VerifyingKey),
            Cooldown(Error),
            Load,
        }
        let check = |state: &KeyState, now: SystemTime| -> Step {
            if let Some(key) = state.keys.get(kid) {
                if state.expires.is_some_and(|e| now < e) {
                    return Step::Hit(*key);
                }
            }
            if state.next_fetch.is_some_and(|n| now < n) {
                return Step::Cooldown(if state.last_failed {
                    Error::LoginKeySource
                } else {
                    Error::InvalidIdToken
                });
            }
            Step::Load
        };
        let inner = &self.inner;
        let now = (inner.clock)();
        match check(&lock_state(&inner.state), now) {
            Step::Hit(k) => return Ok(k),
            Step::Cooldown(e) => return Err(e),
            Step::Load => {}
        }
        // One load at a time; waiters re-check the cache when it finishes.
        let _guard = inner.load_lock.lock().await;
        let now = (inner.clock)();
        match check(&lock_state(&inner.state), now) {
            Step::Hit(k) => return Ok(k),
            Step::Cooldown(e) => return Err(e),
            Step::Load => {}
        }
        let loaded = match tokio::time::timeout(MAX_TIMEOUT, self.load_keys()).await {
            Ok(r) => r,
            Err(_) => Err(Error::LoginKeySource),
        };
        let mut state = lock_state(&inner.state);
        match loaded {
            Ok(keys) => {
                state.keys = keys;
                state.expires = Some(add_or_now(now, KEYS_TTL));
                state.next_fetch = Some(add_or_now(now, REFETCH_AFTER_SUCCESS));
                state.last_failed = false;
                state.keys.get(kid).copied().ok_or(Error::InvalidIdToken)
            }
            Err(e) => {
                state.next_fetch = Some(add_or_now((inner.clock)(), REFETCH_AFTER_FAILURE));
                state.last_failed = true;
                Err(e)
            }
        }
    }

    async fn load_keys(&self) -> Result<HashMap<String, VerifyingKey>> {
        let bad = || Error::LoginKeySource;
        let inner = &self.inner;
        let discovery = self
            .public_json(&format!("{}/.well-known/openid-configuration", inner.base))
            .await?;
        let jwks_uri = format!("{}/oauth/v1/jwks.json", inner.base);
        let string_field = |m: &Map<String, Value>, name: &str| -> Result<String> {
            match m.get(name) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(s)) => Ok(s.clone()),
                Some(_) => Err(bad()),
            }
        };
        let algs = match discovery.get("id_token_signing_alg_values_supported") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or_else(bad))
                .collect::<Result<Vec<_>>>()?,
            Some(_) => return Err(bad()),
        };
        if string_field(&discovery, "issuer")? != inner.issuer
            || string_field(&discovery, "jwks_uri")? != jwks_uri
            || !algs.iter().any(|a| a == "EdDSA")
        {
            return Err(bad());
        }
        let set = self.public_json(&jwks_uri).await?;
        let keys = match set.get("keys") {
            Some(Value::Array(keys)) => keys,
            None | Some(Value::Null) => return Err(bad()),
            Some(_) => return Err(bad()),
        };
        if keys.is_empty() || keys.len() > 32 {
            return Err(bad());
        }
        let mut out = HashMap::new();
        for k in keys {
            let Value::Object(k) = k else {
                return Err(bad());
            };
            let kid = string_field(k, "kid")?;
            let ops_ok = match k.get("key_ops") {
                None | Some(Value::Null) => true,
                Some(Value::Array(ops)) => {
                    if !ops.iter().all(Value::is_string) {
                        return Err(bad());
                    }
                    ops.len() == 1 && ops[0] == "verify"
                }
                Some(_) => return Err(bad()),
            };
            if kid.is_empty()
                || kid.len() > 128
                || out.contains_key(&kid)
                || string_field(k, "kty")? != "OKP"
                || string_field(k, "crv")? != "Ed25519"
                || string_field(k, "alg")? != "EdDSA"
                || string_field(k, "use")? != "sig"
                || k.contains_key("d")
                || !ops_ok
            {
                return Err(bad());
            }
            let x = STRICT_B64
                .decode(string_field(k, "x")?)
                .map_err(|_| bad())?;
            let x: [u8; 32] = x.try_into().map_err(|_| bad())?;
            let key = VerifyingKey::from_bytes(&x).map_err(|_| bad())?;
            out.insert(kid, key);
        }
        Ok(out)
    }

    /// GETs a bounded JSON object from a trusted origin (no redirects).
    async fn public_json(&self, target: &str) -> Result<Map<String, Value>> {
        let bad = || Error::LoginKeySource;
        let inner = &self.inner;
        let resp = inner
            .http
            .get(target)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, inner.user_agent.as_str())
            .timeout(inner.timeout)
            .send()
            .await
            .map_err(|_| bad())?;
        let json_type = header_string(resp.headers(), CONTENT_TYPE.as_str())
            .and_then(|v| v.split(';').next().map(|t| t.trim().to_ascii_lowercase()))
            .is_some_and(|t| t == "application/json");
        if !json_type
            || resp.status().as_u16() != 200
            || resp
                .content_length()
                .is_some_and(|n| n > MAX_PUBLIC_JSON as u64)
            || resp.url().as_str() != Url::parse(target).map_err(|_| bad())?.as_str()
        {
            return Err(bad());
        }
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| bad())? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_PUBLIC_JSON {
                return Err(bad());
            }
        }
        decode_object::<Map<String, Value>>(&body).map_err(|_| bad())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            login_origin("https://issuer.example.test").unwrap(),
            "https://issuer.example.test"
        );
        assert_eq!(
            login_origin("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        for bad in [
            "",
            "http://public.test",
            "https://user:pass@example.test",
            "https://issuer.example.test/path",
            "https://issuer.example.test?",
            "https://issuer.example.test#",
            "https:issuer.example.test",
            "https://issuer.example.test/.",
        ] {
            assert!(login_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn time_helpers_never_panic() {
        assert_eq!(unix(UNIX_EPOCH + Duration::from_secs(42)), 42);
        assert_eq!(unix(UNIX_EPOCH - Duration::from_secs(42)), -42);
        let far = [u64::MAX, i64::MAX as u64, 1 << 62, 1 << 40]
            .into_iter()
            .find_map(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)))
            .unwrap();
        assert!(unix(far) > 0);
        let _ = add_or_now(far, KEYS_TTL);
        if far.checked_add(KEYS_TTL).is_none() {
            assert_eq!(add_or_now(far, KEYS_TTL), far);
        }
    }

    #[test]
    fn device_trust_shape() {
        assert!(valid_device_trust("verified"));
        assert!(valid_device_trust("a_later_level"));
        assert!(!valid_device_trust(""));
        assert!(!valid_device_trust("Not A Level"));
        assert!(!valid_device_trust(&"a".repeat(33)));
    }
}
