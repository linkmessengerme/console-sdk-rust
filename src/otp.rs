//! OTP delivery: `POST /sdk/v1/otp/send` with the `otp` scope.

use crate::client::Client;
use crate::error::{Error, Result};
use crate::idempotency;
use crate::transport::RequestOpts;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported message locales (ISO 639-1). When no locale is set, Link
/// detects it from the phone country code.
pub mod locale {
    /// Russian.
    pub const RU: &str = "ru";
    /// English.
    pub const EN: &str = "en";
    /// Kazakh.
    pub const KK: &str = "kk";
    /// Uzbek.
    pub const UZ: &str = "uz";
}

/// An OTP send request.
///
/// ```
/// use link_console_sdk::otp::{locale, SendRequest};
///
/// let request = SendRequest::new("+85251234567", "123456")
///     .locale(locale::EN)
///     .template_id("tpl_a1b2c3d4e5f6g7h8")
///     .variable("name", "Alex");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SendRequest {
    /// Phone number, with or without a leading `+` (8-15 digits).
    pub phone: String,
    /// The code to deliver: 4-10 latin letters or digits.
    pub code: String,
    /// Optional ISO 639-1 locale (see [`locale`]); empty means auto-detect.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub locale: String,
    /// Optional message template id; empty means the project's default.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub template_id: String,
    /// Optional template substitutions. `{{code}}` is filled from `code`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub variables: BTreeMap<String, String>,
}

impl SendRequest {
    /// A request with a phone and a code.
    pub fn new(phone: impl Into<String>, code: impl Into<String>) -> Self {
        SendRequest {
            phone: phone.into(),
            code: code.into(),
            ..Self::default()
        }
    }

    /// Sets the locale.
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = locale.into();
        self
    }

    /// Sets the template id.
    pub fn template_id(mut self, template_id: impl Into<String>) -> Self {
        self.template_id = template_id.into();
        self
    }

    /// Adds one template variable.
    pub fn variable(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.variables.insert(name.into(), value.into());
        self
    }
}

/// The OTP send answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct SendResponse {
    /// Gateway request id.
    pub request_id: String,
    /// The normalized phone (filled from the request when the answer omits it).
    pub phone: String,
    /// Delivery status, for example `queued`.
    pub status: String,
    /// Template that rendered the message, or `fallback`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub template_used: String,
    /// Locale actually used after auto-detection and fallback.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub locale_used: String,
}

/// OTP API; obtained from [`Client::otp`].
#[derive(Debug, Clone, Copy)]
pub struct OtpService<'a> {
    pub(crate) client: &'a Client,
}

impl OtpService<'_> {
    /// Sends an OTP code.
    ///
    /// The phone is normalized to `+<digits>` and checked, with the code,
    /// before any I/O. An `Idempotency-Key` is always sent: `idempotency_key`
    /// when given (use a stable business key such as
    /// `signup:user-123:attempt-1`), else a generated UUIDv4. The same key is
    /// reused across the SDK's own retries.
    pub async fn send(
        &self,
        request: &SendRequest,
        idempotency_key: Option<&str>,
    ) -> Result<SendResponse> {
        let phone = normalize_phone(&request.phone)?;
        let code = request.code.trim();
        if !valid_code(code) {
            return Err(Error::validation(
                "code must be 4-10 latin letters or digits",
            ));
        }
        let key = idempotency::resolve_default(idempotency_key)?;
        let body = SendRequest {
            phone: phone.clone(),
            code: code.to_owned(),
            locale: request.locale.trim().to_owned(),
            template_id: request.template_id.trim().to_owned(),
            variables: request.variables.clone(),
        };
        let inner = &self.client.inner;
        let opts = RequestOpts {
            idempotency_key: Some(key),
            retry_safe: false,
        };
        let mut out: SendResponse = inner
            .core
            .do_json(&inner.otp_tokens, "/sdk/v1/otp/send", &body, &opts)
            .await?;
        if out.phone.is_empty() {
            out.phone = phone;
        }
        Ok(out)
    }
}

fn all_digits_first_nonzero(s: &str, min: usize, max: usize) -> bool {
    let b = s.as_bytes();
    b.len() >= min
        && b.len() <= max
        && (b'1'..=b'9').contains(&b[0])
        && b.iter().all(u8::is_ascii_digit)
}

/// `^\+[1-9][0-9]{7,14}$` is kept; `^[1-9][0-9]{7,14}$` gets a `+`.
pub(crate) fn normalize_phone(phone: &str) -> Result<String> {
    let phone = phone.trim();
    if let Some(digits) = phone.strip_prefix('+') {
        if all_digits_first_nonzero(digits, 8, 15) {
            return Ok(phone.to_owned());
        }
    } else if all_digits_first_nonzero(phone, 8, 15) {
        return Ok(format!("+{phone}"));
    }
    Err(Error::validation(
        "phone must contain 8-15 digits and may start with +",
    ))
}

fn valid_code(code: &str) -> bool {
    (4..=10).contains(&code.len()) && code.bytes().all(|c| c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_normalization() {
        assert_eq!(normalize_phone("85251234567").unwrap(), "+85251234567");
        assert_eq!(normalize_phone(" +85251234567 ").unwrap(), "+85251234567");
        for bad in [
            "",
            "+",
            "bad phone",
            "+085251234567",
            "1234567",
            "+85251234567123456",
        ] {
            assert!(normalize_phone(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn code_rules() {
        assert!(valid_code("123456"));
        assert!(valid_code("AbC9"));
        assert!(!valid_code("123"));
        assert!(!valid_code("12345678901"));
        assert!(!valid_code("12 34"));
    }
}
