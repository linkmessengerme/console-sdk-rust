//! The server client.

use crate::credentials::{Credentials, CredentialsInfo};
use crate::error::{Error, Result};
use crate::options::{system_clock, ClientOptions, RetryConfig};
use crate::otp::OtpService;
use crate::payments::PaymentsService;
use crate::receipts::ReceiptsService;
use crate::transport::{Core, TokenSource};
use crate::userinfo::{LoginService, MiniAppsService, UserInfoCore};
use reqwest::Url;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// OAuth scope of the OTP API.
pub const SCOPE_OTP: &str = "otp";
/// OAuth scope of the Mini Apps merchant payments API.
pub const SCOPE_PAYMENTS: &str = "payments";
/// OAuth scope of the online receipts API.
pub const SCOPE_RECEIPTS: &str = "receipts";

#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) core: Core,
    pub(crate) otp_tokens: TokenSource,
    pub(crate) payments_tokens: TokenSource,
    pub(crate) receipts_tokens: TokenSource,
    pub(crate) info: CredentialsInfo,
}

/// The Link Console server client.
///
/// `Client` is `Send + Sync` and cheap to clone (an `Arc` inside): build one
/// at startup and share it. App tokens are minted lazily and cached per scope
/// (`otp`, `payments`, `receipts`).
///
/// ```no_run
/// # async fn run() -> Result<(), link_console_sdk::Error> {
/// use link_console_sdk::{otp::SendRequest, Client};
///
/// let client = Client::from_file("link-oauth-client.json")?;
/// let sent = client
///     .otp()
///     .send(&SendRequest::new("+85251234567", "123456"), None)
///     .await?;
/// println!("request_id={} status={}", sent.request_id, sent.status);
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Client {
    pub(crate) inner: Arc<Inner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("client_id", &self.inner.info.client_id)
            .field("api_base_url", &self.inner.info.api_base_url)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Loads the JSON key-file downloaded from Link Console.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_file_with(path, ClientOptions::default())
    }

    /// Loads the key-file with options.
    pub fn from_file_with(path: impl AsRef<Path>, options: ClientOptions) -> Result<Self> {
        let creds = Credentials::load_file(path.as_ref())?;
        Self::from_credentials(creds, options)
    }

    /// Parses key-file contents (JSON string or bytes).
    pub fn from_json(json: impl AsRef<[u8]>) -> Result<Self> {
        Self::from_json_with(json, ClientOptions::default())
    }

    /// Parses key-file contents with options.
    pub fn from_json_with(json: impl AsRef<[u8]>, options: ClientOptions) -> Result<Self> {
        let creds = Credentials::load_json(json.as_ref())?;
        Self::from_credentials(creds, options)
    }

    /// Programmatic construction from a client id, the PEM (PKCS#8 Ed25519)
    /// private key and the API base URL. `token_url` and `issuer` are derived
    /// from the base URL. Prefer [`Client::from_file`].
    pub fn builder(
        client_id: impl Into<String>,
        private_key_pem: impl Into<String>,
        base_url: impl AsRef<str>,
    ) -> ClientBuilder {
        ClientBuilder {
            client_id: client_id.into(),
            private_key_pem: private_key_pem.into(),
            options: ClientOptions::default().base_url(base_url),
        }
    }

    fn from_credentials(creds: Credentials, options: ClientOptions) -> Result<Self> {
        let creds = match &options.base_url {
            Some(base) => creds.with_base_url(base),
            None => creds,
        };
        Self::build(creds, options)
    }

    fn build(creds: Credentials, options: ClientOptions) -> Result<Self> {
        let http = match options.http_client {
            Some(c) => c,
            None => default_http_client()?,
        };
        let base_url = Url::parse(creds.api_base_url.trim_end_matches('/'))
            .map_err(|_| Error::config("base URL must include scheme and host"))?;
        let mut user_agent = format!("link-console-sdk-rust/{}", crate::VERSION);
        if let Some(suffix) = &options.user_agent_suffix {
            user_agent.push(' ');
            user_agent.push_str(suffix);
        }
        let info = CredentialsInfo::from(&creds);
        let core = Core {
            http,
            base_url,
            token_url: creds.token_url,
            client_id: creds.client_id,
            issuer: creds.issuer,
            private_key: creds.private_key,
            user_agent,
            retry: options.retry,
            timeout: options.timeout,
            clock: options.clock.unwrap_or_else(system_clock),
        };
        Ok(Client {
            inner: Arc::new(Inner {
                core,
                otp_tokens: TokenSource::new(SCOPE_OTP),
                payments_tokens: TokenSource::new(SCOPE_PAYMENTS),
                receipts_tokens: TokenSource::new(SCOPE_RECEIPTS),
                info,
            }),
        })
    }

    /// Non-secret details of the loaded credentials (never the key).
    pub fn credentials_info(&self) -> CredentialsInfo {
        self.inner.info.clone()
    }

    /// OTP delivery (scope `otp`).
    pub fn otp(&self) -> OtpService<'_> {
        OtpService { client: self }
    }

    /// Login UserInfo with a user access token.
    pub fn login(&self) -> LoginService {
        LoginService {
            core: self.user_core(),
        }
    }

    /// Mini Apps UserInfo with the `ma_` token.
    pub fn mini_apps(&self) -> MiniAppsService {
        MiniAppsService {
            core: self.user_core(),
        }
    }

    /// Mini Apps merchant payments (scope `payments`).
    pub fn payments(&self) -> PaymentsService<'_> {
        PaymentsService { client: self }
    }

    /// Online receipts (scope `receipts`).
    pub fn receipts(&self) -> ReceiptsService<'_> {
        ReceiptsService { client: self }
    }

    fn user_core(&self) -> UserInfoCore {
        let core = &self.inner.core;
        UserInfoCore {
            http: core.http.clone(),
            base_url: self.inner.info.api_base_url.clone(),
            user_agent: core.user_agent.clone(),
            timeout: core.timeout,
        }
    }
}

/// Builder for programmatic construction; see [`Client::builder`].
///
/// Its `Debug` output never contains the private key.
#[derive(Clone)]
pub struct ClientBuilder {
    client_id: String,
    private_key_pem: String,
    options: ClientOptions,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("client_id", &self.client_id)
            .field("private_key", &"<redacted>")
            .field("options", &self.options)
            .finish()
    }
}

impl ClientBuilder {
    /// Replaces all options (the base URL given to [`Client::builder`] is
    /// kept unless `options` sets one).
    pub fn options(mut self, options: ClientOptions) -> Self {
        let base = self.options.base_url.take();
        self.options = options;
        if self.options.base_url.is_none() {
            self.options.base_url = base;
        }
        self
    }

    /// See [`ClientOptions::base_url`].
    pub fn base_url(mut self, base_url: impl AsRef<str>) -> Self {
        self.options = self.options.base_url(base_url);
        self
    }

    /// See [`ClientOptions::http_client`].
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.options = self.options.http_client(client);
        self
    }

    /// See [`ClientOptions::timeout`].
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.options = self.options.timeout(timeout);
        self
    }

    /// See [`ClientOptions::retry`].
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.options = self.options.retry(retry);
        self
    }

    /// See [`ClientOptions::no_retries`].
    pub fn no_retries(mut self) -> Self {
        self.options = self.options.no_retries();
        self
    }

    /// See [`ClientOptions::user_agent_suffix`].
    pub fn user_agent_suffix(mut self, suffix: impl AsRef<str>) -> Self {
        self.options = self.options.user_agent_suffix(suffix);
        self
    }

    /// Builds the client.
    pub fn build(self) -> Result<Client> {
        let Some(base) = self.options.base_url.clone() else {
            return Err(Error::config(
                "base URL is required: use Client::from_file or pass the key-file api_base_url",
            ));
        };
        let creds = Credentials::from_client_key(&self.client_id, &self.private_key_pem, &base)?;
        Client::build(creds, self.options)
    }
}

pub(crate) fn default_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| Error::config("could not initialize the HTTP client"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync + Clone + 'static>() {}

    /// Every type that holds the private key or an app token, public or
    /// internal, must keep both out of its `Debug` output.
    #[test]
    fn debug_never_prints_key_material_or_tokens() {
        use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        use std::time::{SystemTime, UNIX_EPOCH};

        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let pem_body: Vec<String> = pem
            .lines()
            .filter(|l| !l.starts_with("-----") && !l.is_empty())
            .map(str::to_owned)
            .collect();
        assert!(!pem_body.is_empty());
        let token = "app-token-SECRET-0123456789";
        let check = |what: &str, out: String| {
            for needle in ["PRIVATE KEY", token, "[7, 7, 7", "0707070707"] {
                assert!(!out.contains(needle), "{what} leaks {needle:?}: {out}");
            }
            for line in &pem_body {
                assert!(!out.contains(line.as_str()), "{what} leaks the PEM: {out}");
            }
        };

        let builder = Client::builder("lk_client_test01", pem.clone(), "https://api.example.test")
            .user_agent_suffix("unit/1");
        check("ClientBuilder", format!("{builder:?}"));
        check("ClientBuilder (pretty)", format!("{builder:#?}"));
        assert!(format!("{builder:?}").contains("<redacted>"));

        let key_file = serde_json::json!({
            "type": "link_oauth_client",
            "client_id": "lk_client_test01",
            "private_key": pem,
            "api_base_url": "https://api.example.test",
        })
        .to_string();
        let creds = Credentials::load_json(key_file.as_bytes()).unwrap();
        check("Credentials", format!("{creds:?}"));
        check("Credentials (pretty)", format!("{creds:#?}"));

        let client = builder.build().unwrap();
        let later = SystemTime::now()
            .checked_add(Duration::from_secs(600))
            .unwrap_or(UNIX_EPOCH);
        for source in [
            &client.inner.otp_tokens,
            &client.inner.payments_tokens,
            &client.inner.receipts_tokens,
        ] {
            source.seed(token, later);
            check("TokenSource", format!("{source:?}"));
        }
        check("Client", format!("{client:?}"));
        check("Client (pretty)", format!("{client:#?}"));
        check("Inner", format!("{:?}", client.inner));
        check("Inner (pretty)", format!("{:#?}", client.inner));
        check("Core", format!("{:?}", client.inner.core));
        check(
            "CredentialsInfo",
            format!("{:?}", client.credentials_info()),
        );
        check("ClientOptions", format!("{:?}", ClientOptions::new()));
        let login = client.login();
        check("LoginService", format!("{login:?}"));
        check("MiniAppsService", format!("{:?}", client.mini_apps()));
    }

    #[test]
    fn client_is_send_sync_clone() {
        assert_send_sync::<Client>();
        assert_send_sync::<crate::LoginClient>();
    }
}
