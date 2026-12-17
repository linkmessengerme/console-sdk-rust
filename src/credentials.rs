//! The JSON key-file downloaded from Link Console (`type: "link_oauth_client"`).

use crate::error::{Error, Result};
use crate::wire::null_as_default;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::SigningKey;
use reqwest::Url;
use serde::Deserialize;
use std::fmt;
use std::path::Path;

/// The only supported key-file type.
pub const TYPE_OAUTH_CLIENT: &str = "link_oauth_client";

/// Raw key-file. Every field accepts a missing key or a JSON `null` as empty
/// (Go `encoding/json` semantics), so optional fields fall back to their
/// derived defaults and required ones fail validation with a clear message.
#[derive(Deserialize, Default)]
#[serde(default)]
struct KeyFile {
    #[serde(rename = "type", deserialize_with = "null_as_default")]
    kind: String,
    #[serde(deserialize_with = "null_as_default")]
    client_id: String,
    #[serde(deserialize_with = "null_as_default")]
    private_key: String,
    #[serde(deserialize_with = "null_as_default")]
    token_url: String,
    #[serde(deserialize_with = "null_as_default")]
    api_base_url: String,
    #[serde(deserialize_with = "null_as_default")]
    issuer: String,
    #[serde(deserialize_with = "null_as_default")]
    environment: String,
    #[serde(deserialize_with = "null_as_default")]
    project_id: String,
}

/// A validated key-file with the private key already parsed.
#[derive(Clone)]
pub(crate) struct Credentials {
    pub(crate) kind: String,
    pub(crate) client_id: String,
    pub(crate) private_key: SigningKey,
    pub(crate) token_url: String,
    pub(crate) api_base_url: String,
    pub(crate) issuer: String,
    pub(crate) environment: String,
    pub(crate) project_id: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("type", &self.kind)
            .field("client_id", &self.client_id)
            .field("private_key", &"<redacted>")
            .field("api_base_url", &self.api_base_url)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    pub(crate) fn load_file(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(Error::config("credentials file path is required"));
        }
        let data = std::fs::read(path)
            .map_err(|e| Error::config(format!("read credentials file: {}", e.kind())))?;
        Self::load_json(&data)
    }

    pub(crate) fn load_json(data: &[u8]) -> Result<Self> {
        // serde_json error messages may quote input; never echo key-file content.
        let f: KeyFile = serde_json::from_slice(data)
            .map_err(|_| Error::config("decode credentials JSON: invalid key-file"))?;
        let mut c = Credentials {
            kind: f.kind.trim().to_owned(),
            client_id: f.client_id.trim().to_owned(),
            private_key: SigningKey::from_bytes(&[0u8; 32]),
            token_url: f.token_url.trim().to_owned(),
            api_base_url: f.api_base_url.trim().to_owned(),
            issuer: f.issuer.trim().to_owned(),
            environment: f.environment.trim().to_owned(),
            project_id: f.project_id.trim().to_owned(),
        };
        if c.kind != TYPE_OAUTH_CLIENT {
            return Err(Error::config(format!(
                "credentials type must be \"{TYPE_OAUTH_CLIENT}\""
            )));
        }
        if c.client_id.is_empty() {
            return Err(Error::config("credentials client_id is required"));
        }
        c.private_key = parse_private_key(&f.private_key)?;
        c.normalize_urls()?;
        Ok(c)
    }

    pub(crate) fn from_client_key(client_id: &str, pem: &str, api_base_url: &str) -> Result<Self> {
        let private_key = parse_private_key(pem)?;
        let mut c = Credentials {
            kind: TYPE_OAUTH_CLIENT.to_owned(),
            client_id: client_id.trim().to_owned(),
            private_key,
            token_url: String::new(),
            api_base_url: api_base_url.trim().to_owned(),
            issuer: String::new(),
            environment: String::new(),
            project_id: String::new(),
        };
        if c.client_id.is_empty() {
            return Err(Error::config("credentials client_id is required"));
        }
        c.normalize_urls()?;
        Ok(c)
    }

    /// Derives token_url / issuer from api_base_url when empty, validates URLs.
    fn normalize_urls(&mut self) -> Result<()> {
        validate_url(&self.api_base_url, "api_base_url")?;
        let base = self.api_base_url.trim_end_matches('/');
        if self.token_url.is_empty() {
            self.token_url = format!("{base}/oauth/v1/token");
        }
        if self.issuer.is_empty() {
            self.issuer = base.to_owned();
        }
        validate_url(&self.token_url, "token_url")
    }

    /// Applies a base URL override: requests go to `base`, the issuer is kept.
    pub(crate) fn with_base_url(mut self, base: &str) -> Self {
        self.api_base_url = base.to_owned();
        self.token_url = format!("{}/oauth/v1/token", base.trim_end_matches('/'));
        self
    }
}

pub(crate) fn parse_private_key(pem: &str) -> Result<SigningKey> {
    let pem = pem.trim();
    if !pem.starts_with("-----BEGIN") {
        return Err(Error::config("credentials private_key is not valid PEM"));
    }
    SigningKey::from_pkcs8_pem(pem)
        .map_err(|_| Error::config("credentials private_key must be a PKCS#8 Ed25519 PEM key"))
}

pub(crate) fn validate_url(raw: &str, field: &str) -> Result<()> {
    let u = Url::parse(raw.trim())
        .map_err(|_| Error::config(format!("credentials {field} is invalid")))?;
    if u.scheme() != "https" && u.scheme() != "http" {
        return Err(Error::config(format!(
            "credentials {field} must use http or https"
        )));
    }
    if u.host_str().unwrap_or("").is_empty() {
        return Err(Error::config(format!(
            "credentials {field} host is required"
        )));
    }
    if u.fragment().is_some_and(|f| !f.is_empty()) {
        return Err(Error::config(format!(
            "credentials {field} must not include a fragment"
        )));
    }
    Ok(())
}

/// Public, non-secret details of the loaded credentials. Never contains the key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CredentialsInfo {
    /// Key-file type (`link_oauth_client`).
    pub credentials_type: String,
    /// OAuth client id.
    pub client_id: String,
    /// Console project id (empty for programmatic construction).
    pub project_id: String,
    /// `live` or `test` (empty for programmatic construction).
    pub environment: String,
    /// Base URL used for API calls.
    pub api_base_url: String,
}

impl From<&Credentials> for CredentialsInfo {
    fn from(c: &Credentials) -> Self {
        CredentialsInfo {
            credentials_type: c.kind.clone(),
            client_id: c.client_id.clone(),
            project_id: c.project_id.clone(),
            environment: c.environment.clone(),
            api_base_url: c.api_base_url.clone(),
        }
    }
}
