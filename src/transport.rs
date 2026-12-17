//! HTTP transport: app token (client_credentials + private_key_jwt), product
//! JSON calls with retries, and error decoding.

use crate::error::{
    ApiError, ConnectionError, Error, RateLimitError, Result, CODE_IDEMPOTENCY_KEY_CONFLICT,
    CODE_INSUFFICIENT_SCOPE, CODE_INVALID_TOKEN, CODE_TOO_MANY_REQUESTS,
};
use crate::options::{Clock, RetryConfig};
use crate::wire::null_as_default;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use reqwest::header::{HeaderMap, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const BODY_LIMIT: usize = 1 << 20;
const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ASSERTION_TTL_SECS: u64 = 300;
const TOKEN_EXPIRY_SKEW: Duration = Duration::from_secs(30);
/// Upper bound on how long an app token is cached, whatever `expires_in` says.
const MAX_TOKEN_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Per-call request options.
#[derive(Debug, Default, Clone)]
pub(crate) struct RequestOpts {
    pub(crate) idempotency_key: Option<String>,
    /// Reads and operations with durable idempotency in their body.
    pub(crate) retry_safe: bool,
}

/// Shared HTTP state of a [`Client`](crate::Client).
pub(crate) struct Core {
    pub(crate) http: reqwest::Client,
    pub(crate) base_url: Url,
    pub(crate) token_url: String,
    pub(crate) client_id: String,
    pub(crate) issuer: String,
    pub(crate) private_key: SigningKey,
    pub(crate) user_agent: String,
    pub(crate) retry: RetryConfig,
    pub(crate) timeout: Option<Duration>,
    pub(crate) clock: Clock,
}

impl fmt::Debug for Core {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Core")
            .field("base_url", &self.base_url.as_str())
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("issuer", &self.issuer)
            .field("private_key", &"<redacted>")
            .field("user_agent", &self.user_agent)
            .field("retry", &self.retry)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// A lazily minted, cached app token for one scope.
pub(crate) struct TokenSource {
    scope: &'static str,
    state: tokio::sync::Mutex<Option<(String, SystemTime)>>,
}

impl fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the token itself; `try_lock` keeps Debug non-blocking.
        let cached = self.state.try_lock().ok().map(|s| s.is_some());
        f.debug_struct("TokenSource")
            .field("scope", &self.scope)
            .field("token", &"<redacted>")
            .field("cached", &cached)
            .finish()
    }
}

/// Token endpoint answer; a JSON `null` in any field counts as absent.
#[derive(Deserialize, Default)]
#[serde(default)]
struct TokenResponse {
    #[serde(deserialize_with = "null_as_default")]
    access_token: String,
    #[serde(deserialize_with = "null_as_default")]
    expires_in: i64,
    #[serde(deserialize_with = "null_as_default")]
    error: String,
    #[serde(deserialize_with = "null_as_default")]
    error_description: String,
}

/// Cache deadline for a token minted at `now`: `now + expires_in - 30s`
/// (`now + expires_in` when `expires_in <= 30`). `expires_in` comes from the
/// server, so it is clamped to `0..=MAX_TOKEN_TTL` and the addition is
/// checked: an unrepresentable deadline means "expired" (mint again), never
/// a panic.
fn token_expiry(now: SystemTime, expires_in: i64) -> SystemTime {
    let secs = u64::try_from(expires_in).unwrap_or(0);
    let ttl = Duration::from_secs(secs).min(MAX_TOKEN_TTL);
    let lifetime = if ttl <= TOKEN_EXPIRY_SKEW {
        ttl
    } else {
        ttl - TOKEN_EXPIRY_SKEW
    };
    now.checked_add(lifetime).unwrap_or(now)
}

impl TokenSource {
    pub(crate) fn new(scope: &'static str) -> Self {
        TokenSource {
            scope,
            state: tokio::sync::Mutex::new(None),
        }
    }

    /// Returns the cached token or mints one (one mint at a time).
    pub(crate) async fn token(&self, core: &Core) -> Result<String> {
        let mut state = self.state.lock().await;
        let now = (core.clock)();
        if let Some((token, expiry)) = state.as_ref() {
            if now < *expiry {
                return Ok(token.clone());
            }
        }
        let (token, expiry) = self.mint(core, now).await?;
        *state = Some((token.clone(), expiry));
        Ok(token)
    }

    /// Test hook: puts a token in the cache.
    #[cfg(test)]
    pub(crate) fn seed(&self, token: &str, expiry: SystemTime) {
        *self.state.try_lock().expect("uncontended in tests") = Some((token.to_owned(), expiry));
    }

    /// Clears the cache (on a 401) so the next call mints a new token.
    pub(crate) async fn invalidate(&self) {
        *self.state.lock().await = None;
    }

    async fn mint(&self, core: &Core, now: SystemTime) -> Result<(String, SystemTime)> {
        let assertion = build_assertion(core, now)?;
        let form = [
            ("grant_type", "client_credentials"),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
            ("client_id", core.client_id.as_str()),
            ("scope", self.scope),
        ];
        let mut req = core
            .http
            .post(core.token_url.as_str())
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, core.user_agent.as_str())
            .form(&form);
        if let Some(t) = core.timeout {
            req = req.timeout(t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| Error::Connection(ConnectionError::from_reqwest(e)))?;
        let status = resp.status().as_u16();
        let request_id = header_string(resp.headers(), "x-request-id");
        let body = read_limited(resp, BODY_LIMIT).await?;
        let tr: TokenResponse = serde_json::from_slice(&body).unwrap_or_default();

        if !(200..300).contains(&status) {
            let message = [tr.error_description.as_str(), tr.error.as_str()]
                .into_iter()
                .find(|s| !s.is_empty())
                .map_or_else(|| status_text(status).to_owned(), str::to_owned);
            let mut api = ApiError::new(status, message);
            let code = tr.error.to_uppercase();
            api.code = (!code.is_empty()).then_some(code);
            api.request_id = request_id;
            // 5xx / 408 / 429 stay plain API errors so the retry policy applies.
            if status >= 500 || status == 408 || status == 429 {
                return Err(Error::Api(Box::new(api)));
            }
            return Err(Error::Authentication(Box::new(api)));
        }
        if tr.access_token.is_empty() {
            return Err(Error::Authentication(Box::new(ApiError::new(
                status,
                "token endpoint returned no access_token",
            ))));
        }
        Ok((tr.access_token, token_expiry(now, tr.expires_in)))
    }
}

pub(crate) fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Builds the private_key_jwt client assertion (EdDSA, no `kid`).
fn build_assertion(core: &Core, now: SystemTime) -> Result<String> {
    let mut jti = [0u8; 16];
    getrandom::getrandom(&mut jti).map_err(|_| {
        Error::Connection(ConnectionError::new(
            "the operating system random generator is unavailable",
            false,
        ))
    })?;
    let iat = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let claims = serde_json::json!({
        "iss": core.client_id,
        "sub": core.client_id,
        "aud": core.issuer,
        "iat": iat,
        "exp": iat.saturating_add(ASSERTION_TTL_SECS),
        "jti": b64url(&jti),
    });
    let header = b64url(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let payload = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signature = core.private_key.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", b64url(&signature.to_bytes())))
}

impl Core {
    /// POSTs JSON to `api_base_url + path` with the scope's app token.
    pub(crate) async fn do_json<B, T>(
        &self,
        tokens: &TokenSource,
        path: &str,
        body: &B,
        opts: &RequestOpts,
    ) -> Result<T>
    where
        B: Serialize + ?Sized,
        T: DeserializeOwned + Default,
    {
        let body = serde_json::to_vec(body)
            .map_err(|_| Error::validation("request body could not be encoded as JSON"))?;
        // Always at least one attempt; retries are capped and the sum saturates.
        let mut attempts: u32 = 1;
        if opts.idempotency_key.is_some() || opts.retry_safe {
            attempts = attempts.saturating_add(self.retry.effective_max_retries());
        }
        let mut url = self.base_url.clone();
        url.set_path(&join_path(self.base_url.path(), path));

        let mut last_err = None;
        for attempt in 0..attempts {
            if attempt > 0 {
                tokio::time::sleep(self.retry.backoff(attempt)).await;
            }
            match self.do_once(tokens, &url, &body, opts).await {
                Ok(bytes) => {
                    if bytes.is_empty() {
                        return Ok(T::default());
                    }
                    return serde_json::from_slice(&bytes).map_err(|e| {
                        Error::invalid_response(format!(
                            "invalid API response: the JSON body does not match the contract (line {}, column {})",
                            e.line(),
                            e.column()
                        ))
                    });
                }
                Err(err) => {
                    if !err.is_retryable() {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::invalid_response("invalid API response")))
    }

    async fn do_once(
        &self,
        tokens: &TokenSource,
        url: &Url,
        body: &[u8],
        opts: &RequestOpts,
    ) -> Result<Vec<u8>> {
        let token = tokens.token(self).await?;
        let (mut status, mut headers, mut resp_body) = self.send(url, body, &token, opts).await?;
        // The token may have expired or been revoked since it was cached: mint
        // once more and, if it changed, resend once.
        if status == 401 {
            tokens.invalidate().await;
            if let Ok(new_token) = tokens.token(self).await {
                if new_token != token {
                    (status, headers, resp_body) = self.send(url, body, &new_token, opts).await?;
                }
            }
        }
        if !(200..300).contains(&status) {
            return Err(decode_api_error(status, &headers, resp_body));
        }
        Ok(resp_body)
    }

    async fn send(
        &self,
        url: &Url,
        body: &[u8],
        token: &str,
        opts: &RequestOpts,
    ) -> Result<(u16, HeaderMap, Vec<u8>)> {
        let mut req = self
            .http
            .post(url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, self.user_agent.as_str())
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(body.to_vec());
        if let Some(key) = &opts.idempotency_key {
            req = req.header("Idempotency-Key", key.as_str());
        }
        if let Some(t) = self.timeout {
            req = req.timeout(t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| Error::Connection(ConnectionError::from_reqwest(e)))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = read_limited(resp, BODY_LIMIT).await?;
        Ok((status, headers, body))
    }
}

/// Reads at most `limit` bytes of the body (the rest is discarded).
pub(crate) async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| Error::Connection(ConnectionError::from_reqwest(e)))?
    {
        let room = limit.saturating_sub(out.len());
        if chunk.len() >= room {
            out.extend_from_slice(&chunk[..room]);
            break;
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

pub(crate) fn status_text(status: u16) -> &'static str {
    reqwest::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("")
}

fn join_path(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    format!("{base}/{}", path.trim_start_matches('/'))
}

#[derive(Deserialize)]
struct Envelope {
    error: EnvelopeError,
}

#[derive(Deserialize)]
struct EnvelopeError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    details: Option<Map<String, Value>>,
}

/// `common.v1.ApiError` as ProtoJSON (payments, receipts).
#[derive(Deserialize)]
struct ProtoError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    request_id: String,
    #[serde(default)]
    trace_id: String,
    #[serde(default)]
    field_violations: Option<Vec<Map<String, Value>>>,
    #[serde(default)]
    rate_limit: Option<Map<String, Value>>,
}

/// Maps a non-2xx answer to the matching error variant.
pub(crate) fn decode_api_error(status: u16, headers: &HeaderMap, body: Vec<u8>) -> Error {
    let mut api = ApiError::new(status, status_text(status));
    api.request_id = header_string(headers, "x-request-id");

    match serde_json::from_slice::<Envelope>(&body) {
        Ok(env) if !env.error.code.is_empty() => {
            api.code = Some(env.error.code);
            api.message = env.error.message;
            api.details = env.error.details.unwrap_or_default();
        }
        _ => {
            if let Ok(wire) = serde_json::from_slice::<ProtoError>(&body) {
                if !wire.code.is_empty() {
                    api.code = Some(wire.code);
                    if !wire.detail.is_empty() {
                        api.message = wire.detail;
                    }
                    if api.request_id.is_none() && !wire.request_id.is_empty() {
                        api.request_id = Some(wire.request_id);
                    }
                    if !wire.trace_id.is_empty() {
                        api.details
                            .insert("trace_id".into(), Value::String(wire.trace_id));
                    }
                    if let Some(v) = wire.field_violations {
                        api.details.insert(
                            "field_violations".into(),
                            Value::Array(v.into_iter().map(Value::Object).collect()),
                        );
                    }
                    if let Some(v) = wire.rate_limit {
                        api.details.insert("rate_limit".into(), Value::Object(v));
                    }
                }
            }
        }
    }
    api.body = body;

    match api.code.as_deref() {
        Some(CODE_INVALID_TOKEN)
        | Some(CODE_INSUFFICIENT_SCOPE)
        | Some("ERROR_CODE_UNAUTHENTICATED")
        | Some("ERROR_CODE_PERMISSION_DENIED") => Error::Authentication(Box::new(api)),
        Some(CODE_IDEMPOTENCY_KEY_CONFLICT) => Error::Idempotency(Box::new(api)),
        Some(CODE_TOO_MANY_REQUESTS) | Some("ERROR_CODE_RATE_LIMITED") => {
            Error::RateLimit(Box::new(RateLimitError {
                api,
                retry_after: header_string(headers, "retry-after"),
            }))
        }
        _ => Error::Api(Box::new(api)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded() {
        let retry = RetryConfig::default();
        for attempt in 1..40 {
            let d = retry.backoff(attempt);
            assert!(d <= Duration::from_secs(2));
            assert!(d >= Duration::from_millis(50));
        }
        let tiny = RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_nanos(1),
            max_backoff: Duration::from_nanos(1),
        };
        assert_eq!(tiny.backoff(1), Duration::from_nanos(1));
    }

    #[test]
    fn token_expiry_is_clamped_and_never_panics() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(token_expiry(now, 120), now + Duration::from_secs(90));
        assert_eq!(token_expiry(now, 30), now + Duration::from_secs(30));
        assert_eq!(token_expiry(now, 0), now);
        assert_eq!(token_expiry(now, -5), now);
        assert_eq!(token_expiry(now, i64::MIN), now);
        let cap = now + MAX_TOKEN_TTL - TOKEN_EXPIRY_SKEW;
        assert_eq!(token_expiry(now, i64::MAX), cap);
        assert_eq!(token_expiry(now, 10 * 24 * 60 * 60), cap);
        // A deadline past the representable range means "expired", not a panic.
        let far = [i64::MAX as u64, 1 << 62, 1 << 40, 1 << 34]
            .into_iter()
            .find_map(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)))
            .unwrap();
        let _ = token_expiry(far, i64::MAX);
        if far.checked_add(MAX_TOKEN_TTL).is_none() {
            assert_eq!(token_expiry(far, i64::MAX), far);
        }
    }

    #[test]
    fn token_response_null_fields_are_absent() {
        let tr: TokenResponse = serde_json::from_str(
            r#"{"access_token":"t","expires_in":null,"error":null,"error_description":null}"#,
        )
        .unwrap();
        assert_eq!(tr.access_token, "t");
        assert_eq!(tr.expires_in, 0);
        assert!(tr.error.is_empty() && tr.error_description.is_empty());
    }

    #[test]
    fn join_path_keeps_prefix() {
        assert_eq!(join_path("/", "/sdk/v1/otp/send"), "/sdk/v1/otp/send");
        assert_eq!(
            join_path("/api/", "/sdk/v1/otp/send"),
            "/api/sdk/v1/otp/send"
        );
    }
}
