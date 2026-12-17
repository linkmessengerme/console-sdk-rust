//! Official Rust server SDK for Link Console.
//!
//! * [`Client`]: OTP delivery ([`Client::otp`]), Login and Mini Apps UserInfo
//!   ([`Client::login`], [`Client::mini_apps`]), Mini Apps merchant payments
//!   ([`Client::payments`]) and online receipts ([`Client::receipts`]).
//! * [`LoginClient`]: verifies Login ID tokens on your backend without an app
//!   private key.
//!
//! The client authenticates with OAuth2 `client_credentials` and an Ed25519
//! `private_key_jwt` client assertion, mints and caches short-lived app
//! tokens per scope (`otp`, `payments`, `receipts`), retries safe requests
//! and maps failures to [`Error`].
//!
//! ```no_run
//! use link_console_sdk::{otp::SendRequest, Client};
//!
//! # async fn run() -> Result<(), link_console_sdk::Error> {
//! let client = Client::from_file("link-oauth-client.json")?;
//! let sent = client
//!     .otp()
//!     .send(
//!         &SendRequest::new("+85251234567", "123456"),
//!         Some("signup:user-123:attempt-1"),
//!     )
//!     .await?;
//! println!("request_id={} status={}", sent.request_id, sent.status);
//! # Ok(()) }
//! ```

#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod client;
mod credentials;
mod error;
mod idempotency;
mod login;
mod options;
pub mod otp;
pub mod payments;
pub mod receipts;
mod transport;
mod userinfo;
mod wire;

pub use client::{Client, ClientBuilder, SCOPE_OTP, SCOPE_PAYMENTS, SCOPE_RECEIPTS};
pub use credentials::{CredentialsInfo, TYPE_OAUTH_CLIENT};
pub use error::{
    ApiError, ConnectionError, Error, RateLimitError, ReceiptRefusal, ReceiptResultError, Result,
    CODE_IDEMPOTENCY_KEY_CONFLICT, CODE_INSUFFICIENT_SCOPE, CODE_INVALID_TOKEN,
    CODE_TOO_MANY_REQUESTS,
};
pub use idempotency::{
    idempotency_key_from_external_id, is_valid_idempotency_key, new_idempotency_key,
};
pub use login::{device_trust, IdTokenClaims, LoginClient, LoginConfig};
pub use options::{ClientOptions, RetryConfig, DEFAULT_TIMEOUT};
pub use userinfo::{LoginService, LoginUserInfo, MiniAppProfile, MiniAppUserInfo, MiniAppsService};

/// SDK version, sent in the `link-console-sdk-rust/<version>` User-Agent.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Compiles the README examples as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
