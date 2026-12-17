//! Client options.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Default per-request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Retry policy for requests with an idempotency key or a retry-safe body.
///
/// Retried: connection errors, HTTP 408, 429, 500, 502, 503, 504 and a 409
/// `IDEMPOTENCY_KEY_CONFLICT` whose `details.reason` is `request_in_progress`.
/// A business refusal (a body with a `result` code and no error `code`, such
/// as a receipts recipient limit) is final and never retried, even with HTTP
/// 429 or 503.
/// The same idempotency key and an identical body are sent on every attempt.
/// Backoff: `d = min(initial_backoff * 2^(attempt-1), max_backoff)`, then a
/// sleep of `d/2 + random[0, d/2)`.
///
/// `max_retries` is capped at [`RetryConfig::MAX_RETRIES`]; a call always
/// sends at least one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryConfig {
    /// Retries after the first attempt (`0` disables retries). Values above
    /// [`RetryConfig::MAX_RETRIES`] are treated as that cap.
    pub max_retries: u32,
    /// First backoff (a zero value means 100 ms).
    pub initial_backoff: Duration,
    /// Backoff cap (a zero value means 2 s).
    pub max_backoff: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
        }
    }
}

impl RetryConfig {
    /// The largest number of retries the SDK performs after the first
    /// attempt, whatever `max_retries` says.
    pub const MAX_RETRIES: u32 = 10;

    /// `max_retries` clamped to [`RetryConfig::MAX_RETRIES`].
    pub(crate) fn effective_max_retries(&self) -> u32 {
        self.max_retries.min(Self::MAX_RETRIES)
    }

    /// No retries.
    pub fn none() -> Self {
        RetryConfig {
            max_retries: 0,
            ..Self::default()
        }
    }

    pub(crate) fn backoff(&self, attempt: u32) -> Duration {
        let base = if self.initial_backoff.is_zero() {
            Duration::from_millis(100)
        } else {
            self.initial_backoff
        };
        let max = if self.max_backoff.is_zero() {
            Duration::from_secs(2)
        } else {
            self.max_backoff
        };
        let shift = attempt.saturating_sub(1).min(30);
        let delay = base.checked_mul(1u32 << shift).map_or(max, |d| d.min(max));
        if delay <= Duration::from_nanos(1) {
            return delay;
        }
        let half = delay / 2;
        let half_nanos = half.as_nanos().min(u64::MAX as u128) as u64;
        let jitter = if half_nanos == 0 {
            0
        } else {
            random_u64() % half_nanos
        };
        half + Duration::from_nanos(jitter)
    }
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    if getrandom::getrandom(&mut b).is_err() {
        return 0;
    }
    u64::from_le_bytes(b)
}

pub(crate) type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

pub(crate) fn system_clock() -> Clock {
    Arc::new(SystemTime::now)
}

/// Options for [`Client`](crate::Client) construction.
///
/// ```
/// use std::time::Duration;
/// use link_console_sdk::{ClientOptions, RetryConfig};
///
/// let options = ClientOptions::new()
///     .timeout(Duration::from_secs(5))
///     .retry(RetryConfig { max_retries: 3, ..RetryConfig::default() })
///     .user_agent_suffix("my-backend/1.2");
/// ```
#[derive(Clone)]
pub struct ClientOptions {
    pub(crate) base_url: Option<String>,
    pub(crate) http_client: Option<reqwest::Client>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) retry: RetryConfig,
    pub(crate) user_agent_suffix: Option<String>,
    pub(crate) clock: Option<Clock>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            base_url: None,
            http_client: None,
            timeout: Some(DEFAULT_TIMEOUT),
            retry: RetryConfig::default(),
            user_agent_suffix: None,
            clock: None,
        }
    }
}

impl fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOptions")
            .field("base_url", &self.base_url)
            .field("custom_http_client", &self.http_client.is_some())
            .field("timeout", &self.timeout)
            .field("retry", &self.retry)
            .field("user_agent_suffix", &self.user_agent_suffix)
            .finish()
    }
}

impl ClientOptions {
    /// Default options: 10 s timeout, 2 retries, SDK-built HTTP client.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the API base URL. With a key-file it replaces `api_base_url`
    /// and sets `token_url` to `<base>/oauth/v1/token`; the issuer is kept.
    pub fn base_url(mut self, base_url: impl AsRef<str>) -> Self {
        let trimmed = base_url.as_ref().trim().trim_end_matches('/');
        self.base_url = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Uses your own `reqwest::Client` (proxies, TLS roots, connection pool).
    ///
    /// Build it with `redirect(reqwest::redirect::Policy::none())`: the SDK
    /// rejects redirected UserInfo answers, and API calls are never meant to
    /// be redirected. The SDK's own client never follows redirects or stores
    /// cookies.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Per-request timeout (default 10 s), applied to every call including
    /// the token exchange. `Duration::ZERO` disables the per-request timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = (!timeout.is_zero()).then_some(timeout);
        self
    }

    /// Retry policy (default: 2 retries, 100 ms initial, 2 s max backoff).
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.retry = retry;
        self
    }

    /// Disables retries.
    pub fn no_retries(mut self) -> Self {
        self.retry = RetryConfig::none();
        self
    }

    /// Appends ` <suffix>` to the `link-console-sdk-rust/<version>` User-Agent.
    pub fn user_agent_suffix(mut self, suffix: impl AsRef<str>) -> Self {
        let trimmed = suffix.as_ref().trim();
        self.user_agent_suffix = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Test hook: replaces the wall clock. Not part of the stable API.
    #[doc(hidden)]
    pub fn __clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }
}
