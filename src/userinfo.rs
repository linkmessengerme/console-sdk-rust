//! Login and Mini Apps UserInfo with a user-supplied bearer.
//!
//! UserInfo uses only the access token passed to each call: no app token, no
//! retries, no redirects, no cookies and no caching.

use crate::error::{ApiError, ConnectionError, Error, RateLimitError, Result};
use crate::error::{CODE_INSUFFICIENT_SCOPE, CODE_INVALID_TOKEN, CODE_TOO_MANY_REQUESTS};
use reqwest::header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, USER_AGENT};
use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const MAX_BODY: usize = 64 * 1024;
const INVALID_RESPONSE: &str = "invalid API response";
const INVALID_TOKEN: &str = "a valid user access token is required";
const UNTRUSTED_ORIGIN: &str =
    "UserInfo requires a trusted HTTPS API origin (HTTP only on loopback)";

/// Login UserInfo (`GET /oauth/v1/userinfo`). Only currently authorized
/// fields are present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoginUserInfo {
    /// Subject (stable user id for your application).
    #[serde(default)]
    pub sub: String,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// Avatar URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// Phone in `+<digits>` form, when the `phone` scope is authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
    /// Phone verification flag; `None` when absent (absence is not `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number_verified: Option<bool>,
}

/// Mini App profile fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MiniAppProfile {
    /// Display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Username.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Avatar URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

/// Mini Apps UserInfo (`GET /miniapps/v1/userinfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MiniAppUserInfo {
    /// Subject.
    #[serde(default)]
    pub sub: String,
    /// Profile, when authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<MiniAppProfile>,
    /// Phone in `+<digits>` form, when authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
    /// Phone verification flag; `None` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number_verified: Option<bool>,
}

/// What a UserInfo call needs: HTTP client, origin, User-Agent, timeout.
#[derive(Clone)]
pub(crate) struct UserInfoCore {
    pub(crate) http: reqwest::Client,
    pub(crate) base_url: String,
    pub(crate) user_agent: String,
    pub(crate) timeout: Option<Duration>,
}

/// Login UserInfo; obtained from [`Client::login`](crate::Client::login) or
/// used through [`LoginClient`](crate::LoginClient).
#[derive(Clone)]
pub struct LoginService {
    pub(crate) core: UserInfoCore,
}

impl std::fmt::Debug for LoginService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginService").finish_non_exhaustive()
    }
}

/// Mini Apps UserInfo; obtained from [`Client::mini_apps`](crate::Client::mini_apps).
#[derive(Clone)]
pub struct MiniAppsService {
    pub(crate) core: UserInfoCore,
}

impl std::fmt::Debug for MiniAppsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MiniAppsService").finish_non_exhaustive()
    }
}

impl LoginService {
    /// Reads fresh UserInfo with a Login user access token.
    ///
    /// `expected_subject` binds the answer to your already verified session:
    /// a different `sub` is [`Error::InvalidResponse`].
    pub async fn get_user_info(
        &self,
        access_token: &str,
        expected_subject: Option<&str>,
    ) -> Result<LoginUserInfo> {
        check_expected(expected_subject)?;
        let mut out: LoginUserInfo = self
            .core
            .get_user_json("/oauth/v1/userinfo", access_token)
            .await?;
        validate_user(&out.sub, out.phone_number.as_deref(), expected_subject)?;
        if out.phone_number.is_none() {
            out.phone_number_verified = None;
        }
        Ok(out)
    }
}

impl MiniAppsService {
    /// Reads fresh UserInfo with the short-lived `ma_` token from Mini App init.
    pub async fn get_user_info(
        &self,
        access_token: &str,
        expected_subject: Option<&str>,
    ) -> Result<MiniAppUserInfo> {
        if !valid_mini_app_token(access_token) {
            return Err(Error::validation(INVALID_TOKEN));
        }
        check_expected(expected_subject)?;
        let mut out: MiniAppUserInfo = self
            .core
            .get_user_json("/miniapps/v1/userinfo", access_token)
            .await?;
        validate_user(&out.sub, out.phone_number.as_deref(), expected_subject)?;
        if out.phone_number.is_none() {
            out.phone_number_verified = None;
        }
        Ok(out)
    }
}

fn check_expected(expected: Option<&str>) -> Result<()> {
    match expected {
        Some(s) if s.is_empty() || s.len() > 255 => Err(Error::validation(
            "expected subject must be non-empty and at most 255 bytes",
        )),
        _ => Ok(()),
    }
}

fn validate_user(sub: &str, phone: Option<&str>, expected: Option<&str>) -> Result<()> {
    let phone_ok = phone.map_or(true, |p| {
        p.strip_prefix('+')
            .is_some_and(|d| (7..=15).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_digit()))
    });
    if sub.is_empty() || sub.len() > 255 || expected.is_some_and(|e| e != sub) || !phone_ok {
        return Err(Error::invalid_response(INVALID_RESPONSE));
    }
    Ok(())
}

/// `^[A-Za-z0-9._~+/-]+=*$`, at most 8192 bytes.
fn valid_bearer(token: &str) -> bool {
    if token.is_empty() || token.len() > 8192 {
        return false;
    }
    let body = token.trim_end_matches('=');
    !body.is_empty()
        && body.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'+' | b'/' | b'-')
        })
}

/// Exactly 46 characters: `ma_` + 43 of `[A-Za-z0-9_-]`.
fn valid_mini_app_token(token: &str) -> bool {
    token.len() == 46
        && token.starts_with("ma_")
        && token.as_bytes()[3..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

pub(crate) fn is_loopback(u: &Url) -> bool {
    matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

fn connection_failed(err: Option<&reqwest::Error>) -> Error {
    // Transport errors may echo the request; never attach their raw cause.
    let timeout = err.is_some_and(reqwest::Error::is_timeout);
    Error::Connection(ConnectionError::new("UserInfo request failed", timeout))
}

impl UserInfoCore {
    pub(crate) async fn get_user_json<T: DeserializeOwned>(
        &self,
        path: &str,
        token: &str,
    ) -> Result<T> {
        if !valid_bearer(token) {
            return Err(Error::validation(INVALID_TOKEN));
        }
        let mut u = Url::parse(self.base_url.trim_end_matches('/'))
            .map_err(|_| Error::config(UNTRUSTED_ORIGIN))?;
        let secure = u.scheme() == "https" || (u.scheme() == "http" && is_loopback(&u));
        if !secure
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || u.path() != "/"
        {
            return Err(Error::config(UNTRUSTED_ORIGIN));
        }
        u.set_path(path);
        let target = u.to_string();
        let mut req = self
            .http
            .get(u)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .header(CACHE_CONTROL, "no-store")
            .header(USER_AGENT, self.user_agent.as_str());
        req = req.timeout(self.timeout.unwrap_or(Duration::from_secs(10)));
        let resp = req.send().await.map_err(|e| connection_failed(Some(&e)))?;
        if resp.url().as_str() != target {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        let status = resp.status().as_u16();
        if status != 200 {
            let mut api = ApiError::new(status, "UserInfo request failed");
            return Err(match status {
                401 => {
                    api.code = Some(CODE_INVALID_TOKEN.into());
                    Error::Authentication(Box::new(api))
                }
                403 => {
                    api.code = Some(CODE_INSUFFICIENT_SCOPE.into());
                    Error::Authentication(Box::new(api))
                }
                429 => {
                    api.code = Some(CODE_TOO_MANY_REQUESTS.into());
                    Error::RateLimit(Box::new(RateLimitError {
                        api,
                        retry_after: None,
                    }))
                }
                _ => Error::Api(Box::new(api)),
            });
        }
        let json_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().eq_ignore_ascii_case("application/json"))
            .unwrap_or(false);
        if !json_type || resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        let body = read_capped(resp).await?;
        decode_object(&body)
    }
}

async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                out.extend_from_slice(&chunk);
                if out.len() > MAX_BODY {
                    return Err(Error::invalid_response(INVALID_RESPONSE));
                }
            }
            Ok(None) => return Ok(out),
            Err(e) => return Err(connection_failed(Some(&e))),
        }
    }
}

/// Decodes a bounded UTF-8 JSON object into `T`; anything else is an invalid response.
pub(crate) fn decode_object<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    let invalid = || Error::invalid_response(INVALID_RESPONSE);
    let text = std::str::from_utf8(body).map_err(|_| invalid())?;
    let value: Value = serde_json::from_str(text).map_err(|_| invalid())?;
    if !value.is_object() {
        return Err(invalid());
    }
    serde_json::from_value(value).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_rules() {
        assert!(valid_bearer("user-token"));
        assert!(valid_bearer("abc.def_ghi~+/-=="));
        assert!(!valid_bearer(""));
        assert!(!valid_bearer("Bearer token"));
        assert!(!valid_bearer("token\r\nHeader: value"));
        assert!(!valid_bearer("=="));
        assert!(!valid_bearer(&"x".repeat(8193)));
    }

    #[test]
    fn mini_app_token_rules() {
        assert!(valid_mini_app_token(&format!("ma_{}", "x".repeat(43))));
        assert!(!valid_mini_app_token("oauth-token"));
        assert!(!valid_mini_app_token(&format!("ma_{}!", "x".repeat(42))));
    }
}
