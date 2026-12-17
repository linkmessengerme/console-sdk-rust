//! Error taxonomy.
//!
//! * [`Error::Config`] and [`Error::Validation`] are raised locally, before any
//!   request leaves the process (bad credentials, options, phone, code, keys).
//! * [`Error::Api`] and its specializations ([`Error::Authentication`],
//!   [`Error::Idempotency`], [`Error::RateLimit`], [`Error::ReceiptResult`]):
//!   the API answered with a non-2xx status.
//! * [`Error::Connection`]: no HTTP response (network failure, timeout).
//! * [`Error::InvalidResponse`]: a 2xx answer that does not match the contract.
//! * [`Error::InvalidIdToken`], [`Error::LoginKeySource`],
//!   [`Error::InvalidLoginConfig`]: Login ID token verification.
//!
//! Messages never contain tokens, private keys, phone numbers or response bodies.

use crate::receipts::ReceiptRef;
use serde_json::{Map, Value};
use std::fmt;

/// Result alias used across the SDK.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Error code: invalid or expired access token.
pub const CODE_INVALID_TOKEN: &str = "INVALID_TOKEN";
/// Error code: the token lacks the scope the call requires.
pub const CODE_INSUFFICIENT_SCOPE: &str = "INSUFFICIENT_SCOPE";
/// Error code: the idempotency key was reused with another payload, or is in flight.
pub const CODE_IDEMPOTENCY_KEY_CONFLICT: &str = "IDEMPOTENCY_KEY_CONFLICT";
/// Error code: rate limit exceeded.
pub const CODE_TOO_MANY_REQUESTS: &str = "TOO_MANY_REQUESTS";

/// Every error this SDK returns.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Invalid credentials or client configuration.
    #[error("link: {0}")]
    Config(String),
    /// Invalid input, detected before any I/O.
    #[error("link: {0}")]
    Validation(String),
    /// A successful HTTP answer that does not match the API contract.
    #[error("link: {0}")]
    InvalidResponse(String),
    /// The request did not produce an HTTP response.
    #[error(transparent)]
    Connection(ConnectionError),
    /// A non-2xx answer without a more specific classification.
    #[error(transparent)]
    Api(Box<ApiError>),
    /// The bearer was rejected or access was denied (`INVALID_TOKEN`,
    /// `INSUFFICIENT_SCOPE`, `ERROR_CODE_UNAUTHENTICATED`,
    /// `ERROR_CODE_PERMISSION_DENIED`), or the token endpoint refused the client.
    #[error(transparent)]
    Authentication(Box<ApiError>),
    /// `IDEMPOTENCY_KEY_CONFLICT`.
    #[error(transparent)]
    Idempotency(Box<ApiError>),
    /// `TOO_MANY_REQUESTS` or `ERROR_CODE_RATE_LIMITED`.
    #[error(transparent)]
    RateLimit(Box<RateLimitError>),
    /// A receipts refusal: a non-2xx answer carrying a `result` code.
    #[error(transparent)]
    ReceiptResult(Box<ReceiptResultError>),
    /// A Login ID token failed validation.
    #[error("link: ID token validation failed")]
    InvalidIdToken,
    /// Login discovery or signing keys are unavailable or untrusted.
    #[error("link: Login signing keys unavailable")]
    LoginKeySource,
    /// The trusted Login configuration is invalid.
    #[error("link: invalid Login configuration")]
    InvalidLoginConfig,
}

impl Error {
    /// The HTTP error details, for every variant that carries an HTTP answer.
    pub fn api_error(&self) -> Option<&ApiError> {
        match self {
            Error::Api(e) | Error::Authentication(e) | Error::Idempotency(e) => Some(e),
            Error::RateLimit(e) => Some(&e.api),
            Error::ReceiptResult(e) => Some(&e.api),
            _ => None,
        }
    }

    /// HTTP status code of the answer, if there was one.
    pub fn status_code(&self) -> Option<u16> {
        self.api_error().map(|e| e.status_code)
    }

    /// Whether this is [`Error::Authentication`].
    pub fn is_authentication(&self) -> bool {
        matches!(self, Error::Authentication(_))
    }

    /// Whether this is [`Error::RateLimit`].
    pub fn is_rate_limit(&self) -> bool {
        matches!(self, Error::RateLimit(_))
    }

    /// Whether this is [`Error::Idempotency`].
    pub fn is_idempotency(&self) -> bool {
        matches!(self, Error::Idempotency(_))
    }

    /// Whether this is [`Error::Connection`].
    pub fn is_connection(&self) -> bool {
        matches!(self, Error::Connection(_))
    }

    /// Whether this is [`Error::Validation`].
    pub fn is_validation(&self) -> bool {
        matches!(self, Error::Validation(_))
    }

    /// Whether this is [`Error::Config`].
    pub fn is_config(&self) -> bool {
        matches!(self, Error::Config(_))
    }

    /// Whether this is [`Error::InvalidResponse`].
    pub fn is_invalid_response(&self) -> bool {
        matches!(self, Error::InvalidResponse(_))
    }

    /// Whether the request timed out.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Error::Connection(c) if c.is_timeout())
    }

    /// The receipts refusal, if this is [`Error::ReceiptResult`].
    pub fn receipt_result(&self) -> Option<&ReceiptResultError> {
        match self {
            Error::ReceiptResult(e) => Some(e),
            _ => None,
        }
    }

    /// The short receipts refusal code, if this is a known receipts refusal.
    pub fn receipt_refusal(&self) -> Option<ReceiptRefusal> {
        self.receipt_result().and_then(|e| e.refusal)
    }

    pub(crate) fn validation(msg: impl Into<String>) -> Self {
        Error::Validation(msg.into())
    }

    pub(crate) fn config(msg: impl Into<String>) -> Self {
        Error::Config(msg.into())
    }

    pub(crate) fn invalid_response(msg: impl Into<String>) -> Self {
        Error::InvalidResponse(msg.into())
    }

    /// Whether a failed attempt may be retried (only for calls with an
    /// idempotency key or marked retry-safe). A business refusal is final,
    /// whatever its HTTP status.
    pub(crate) fn is_retryable(&self) -> bool {
        if self.is_connection() {
            return true;
        }
        let Some(api) = self.api_error() else {
            return false;
        };
        if api.is_business_result() {
            return false;
        }
        match api.status_code {
            408 | 429 | 500 | 502 | 503 | 504 => true,
            409 => {
                api.code.as_deref() == Some(CODE_IDEMPOTENCY_KEY_CONFLICT)
                    && api.details.get("reason").and_then(Value::as_str)
                        == Some("request_in_progress")
            }
            _ => false,
        }
    }
}

/// A non-2xx HTTP answer.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ApiError {
    /// HTTP status code.
    pub status_code: u16,
    /// Error code (`INVALID_TOKEN`, `ERROR_CODE_NOT_FOUND`, ...), when the body had one.
    pub code: Option<String>,
    /// Human-readable message; the HTTP reason phrase when the body had none.
    pub message: String,
    /// Error details. For ProtoJSON errors: `trace_id`, `field_violations`,
    /// `rate_limit` (only those present).
    pub details: Map<String, Value>,
    /// `X-Request-Id` response header, else the body's `request_id`.
    pub request_id: Option<String>,
    /// Raw response body (at most 1 MiB).
    pub body: Vec<u8>,
}

impl ApiError {
    pub(crate) fn new(status_code: u16, message: impl Into<String>) -> Self {
        ApiError {
            status_code,
            code: None,
            message: message.into(),
            details: Map::new(),
            request_id: None,
            body: Vec::new(),
        }
    }

    /// A business refusal: no error `code` and a JSON body with a non-empty
    /// string `result` (for example a receipt recipient limit). The same
    /// request gets the same answer, so it is never retried.
    pub(crate) fn is_business_result(&self) -> bool {
        self.code.is_none()
            && serde_json::from_slice::<Value>(&self.body)
                .ok()
                .and_then(|v| v.get("result")?.as_str().map(|r| !r.is_empty()))
                .unwrap_or(false)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(code) => write!(
                f,
                "link: API error {code} ({}): {}",
                self.status_code, self.message
            ),
            None => write!(
                f,
                "link: API error ({}): {}",
                self.status_code, self.message
            ),
        }
    }
}

impl std::error::Error for ApiError {}

/// A rate-limited answer.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct RateLimitError {
    /// The HTTP error details.
    pub api: ApiError,
    /// Raw `Retry-After` header value, if present.
    pub retry_after: Option<String>,
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.api.fmt(f)
    }
}

impl std::error::Error for RateLimitError {}

/// The request did not produce an HTTP response.
#[derive(Debug)]
pub struct ConnectionError {
    message: String,
    timeout: bool,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl ConnectionError {
    pub(crate) fn new(message: impl Into<String>, timeout: bool) -> Self {
        ConnectionError {
            message: message.into(),
            timeout,
            source: None,
        }
    }

    pub(crate) fn from_reqwest(err: reqwest::Error) -> Self {
        ConnectionError {
            message: if err.is_timeout() {
                "request timed out".to_owned()
            } else {
                "request failed".to_owned()
            },
            timeout: err.is_timeout(),
            source: Some(Box::new(err.without_url())),
        }
    }

    /// Whether the request timed out.
    pub fn is_timeout(&self) -> bool {
        self.timeout
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "link: connection error: {}", self.message)
    }
}

impl std::error::Error for ConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// Short code of a receipts refusal (the wire `result` without its
/// `CREATE_RECEIPT_RESULT_CODE_` / `MARK_INVOICE_PAID_RESULT_CODE_` /
/// `CANCEL_INVOICE_RESULT_CODE_` prefix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReceiptRefusal {
    /// `IDEMPOTENCY_CONFLICT` (409): the key or external id was used with another request.
    IdempotencyConflict,
    /// `RECIPIENT_NOT_FOUND` (404): the recipient is not a Link user.
    RecipientNotFound,
    /// `RECIPIENT_LIMIT` (429): the recipient limit is reached.
    RecipientLimit,
    /// `MERCHANT_NOT_ENABLED` (403): the merchant is not enabled for receipts.
    MerchantNotEnabled,
    /// `PHONE_SEND_NOT_ALLOWED` (403): sending by phone is not allowed.
    PhoneSendNotAllowed,
    /// `MINIAPP_NOT_IN_PROJECT` (403): the mini app is not in the project.
    MiniappNotInProject,
    /// `INVALID_TOTALS` (422): the totals do not add up.
    InvalidTotals,
    /// `REF_NOT_FOUND` (422): the referenced receipt was not found.
    RefNotFound,
    /// `REFUND_EXCEEDS_TOTAL` (422): the refund exceeds the receipt total.
    RefundExceedsTotal,
    /// `SENDER_NOT_READY` (503): retry later with the same idempotency key.
    SenderNotReady,
    /// `NOT_FOUND` (404): the receipt was not found.
    NotFound,
    /// `NOT_INVOICE` (422): the receipt is not an invoice.
    NotInvoice,
    /// `INVOICE_CLOSED` (409): the invoice is closed.
    InvoiceClosed,
}

impl ReceiptRefusal {
    /// Maps a short code; `None` for codes this SDK version does not know.
    pub fn from_short_code(code: &str) -> Option<Self> {
        Some(match code {
            "IDEMPOTENCY_CONFLICT" => Self::IdempotencyConflict,
            "RECIPIENT_NOT_FOUND" => Self::RecipientNotFound,
            "RECIPIENT_LIMIT" => Self::RecipientLimit,
            "MERCHANT_NOT_ENABLED" => Self::MerchantNotEnabled,
            "PHONE_SEND_NOT_ALLOWED" => Self::PhoneSendNotAllowed,
            "MINIAPP_NOT_IN_PROJECT" => Self::MiniappNotInProject,
            "INVALID_TOTALS" => Self::InvalidTotals,
            "REF_NOT_FOUND" => Self::RefNotFound,
            "REFUND_EXCEEDS_TOTAL" => Self::RefundExceedsTotal,
            "SENDER_NOT_READY" => Self::SenderNotReady,
            "NOT_FOUND" => Self::NotFound,
            "NOT_INVOICE" => Self::NotInvoice,
            "INVOICE_CLOSED" => Self::InvoiceClosed,
            _ => return None,
        })
    }

    /// The short code.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            Self::RecipientNotFound => "RECIPIENT_NOT_FOUND",
            Self::RecipientLimit => "RECIPIENT_LIMIT",
            Self::MerchantNotEnabled => "MERCHANT_NOT_ENABLED",
            Self::PhoneSendNotAllowed => "PHONE_SEND_NOT_ALLOWED",
            Self::MiniappNotInProject => "MINIAPP_NOT_IN_PROJECT",
            Self::InvalidTotals => "INVALID_TOTALS",
            Self::RefNotFound => "REF_NOT_FOUND",
            Self::RefundExceedsTotal => "REFUND_EXCEEDS_TOTAL",
            Self::SenderNotReady => "SENDER_NOT_READY",
            Self::NotFound => "NOT_FOUND",
            Self::NotInvoice => "NOT_INVOICE",
            Self::InvoiceClosed => "INVOICE_CLOSED",
        }
    }

    fn description(&self) -> &'static str {
        match self {
            Self::IdempotencyConflict => "receipt idempotency conflict",
            Self::RecipientNotFound => "receipt recipient not found",
            Self::RecipientLimit => "receipt recipient limit reached",
            Self::MerchantNotEnabled => "merchant is not enabled for receipts",
            Self::PhoneSendNotAllowed => "sending receipts by phone is not allowed",
            Self::MiniappNotInProject => "mini app is not in the project",
            Self::InvalidTotals => "receipt totals do not add up",
            Self::RefNotFound => "referenced receipt not found",
            Self::RefundExceedsTotal => "refund exceeds the receipt total",
            Self::SenderNotReady => "receipt sender is not ready, retry later with the same key",
            Self::NotFound => "receipt not found",
            Self::NotInvoice => "receipt is not an invoice",
            Self::InvoiceClosed => "invoice is closed",
        }
    }
}

impl fmt::Display for ReceiptRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const RESULT_PREFIXES: [&str; 3] = [
    "CREATE_RECEIPT_RESULT_CODE_",
    "MARK_INVOICE_PAID_RESULT_CODE_",
    "CANCEL_INVOICE_RESULT_CODE_",
];

/// A receipts refusal: a non-2xx answer whose JSON body carries a `result` code.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ReceiptResultError {
    /// The full wire code, for example `CREATE_RECEIPT_RESULT_CODE_RECIPIENT_NOT_FOUND`.
    pub result: String,
    /// The short code (prefix stripped), for example `RECIPIENT_NOT_FOUND`.
    pub short_code: String,
    /// The known refusal, or `None` for a code this SDK version does not know.
    pub refusal: Option<ReceiptRefusal>,
    /// The receipt the service attached to the refusal, if any.
    pub receipt: Option<ReceiptRef>,
    /// The HTTP error details (status, request id, raw body).
    pub api: ApiError,
}

impl ReceiptResultError {
    pub(crate) fn new(result: String, receipt: Option<ReceiptRef>, api: ApiError) -> Self {
        let short_code = RESULT_PREFIXES
            .iter()
            .find_map(|p| result.strip_prefix(p))
            .unwrap_or(&result)
            .to_owned();
        let refusal = ReceiptRefusal::from_short_code(&short_code);
        ReceiptResultError {
            result,
            short_code,
            refusal,
            receipt,
            api,
        }
    }

    /// HTTP status code.
    pub fn status_code(&self) -> u16 {
        self.api.status_code
    }

    /// `X-Request-Id` of the answer.
    pub fn request_id(&self) -> Option<&str> {
        self.api.request_id.as_deref()
    }
}

impl fmt::Display for ReceiptResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.refusal {
            Some(r) => write!(f, "link: {} ({})", r.description(), self.result),
            None => write!(f, "link: receipts refusal {}", self.result),
        }
    }
}

impl std::error::Error for ReceiptResultError {}
