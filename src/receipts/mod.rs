//! Online receipts (`receipts` scope), base path `/sdk/v1/receipts`.
//!
//! Writes always send an `Idempotency-Key` (1-128 letters, digits, `_`, `-`,
//! `:`), and the SDK never invents a random one, so a retry cannot silently
//! create a duplicate receipt. `create` needs your key or an `external_id`
//! (the key is then `ext-` plus the first 40 hex characters of the SHA-256 of
//! the external id); mark-paid and cancel default to `paid-<receipt_id>` and
//! `cancel-<receipt_id>`. Refusals are [`Error::ReceiptResult`]; a refusal is
//! final and never retried, even with HTTP 429 or 503 (try again later with the
//! same key). Gateway errors without a result code (408, 429, 5xx) are retried
//! with the same key.

mod types;

pub use crate::error::{ReceiptRefusal, ReceiptResultError};
pub use types::*;

use crate::client::Client;
use crate::error::{Error, Result};
use crate::idempotency;
use crate::transport::RequestOpts;
use serde::{Deserialize, Serialize};

const BASE_PATH: &str = "/sdk/v1/receipts";
/// Gateway limit for the receipts `Idempotency-Key`.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
const INVALID_RESPONSE: &str = "invalid receipts response";
const INVALID_KEY: &str =
    "invalid Idempotency-Key: use 1-128 letters, digits, underscore, dash or colon";

/// Receipts API; obtained from [`Client::receipts`].
#[derive(Debug, Clone, Copy)]
pub struct ReceiptsService<'a> {
    pub(crate) client: &'a Client,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RefEnvelope {
    result: String,
    receipt: Option<ReceiptRef>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ReceiptEnvelope {
    receipt: Option<Receipt>,
}

#[derive(Serialize)]
struct ByReceiptId<'a> {
    receipt_id: &'a str,
}

#[derive(Serialize)]
struct ByExternalId<'a> {
    external_id: &'a str,
}

/// `paid-<receipt_id>` / `cancel-<receipt_id>`; the external id hash when only
/// that is set.
fn state_key(prefix: &str, receipt_id: &str, external_id: &str) -> String {
    if !receipt_id.is_empty() {
        return format!("{prefix}{receipt_id}");
    }
    format!(
        "{prefix}{}",
        idempotency::idempotency_key_from_external_id(external_id)
    )
}

fn exactly_one(receipt_id: &str, external_id: &str) -> bool {
    receipt_id.is_empty() != external_id.is_empty()
}

/// `^[A-Z]{3}$`.
fn is_currency(currency: &str) -> bool {
    currency.len() == 3 && currency.bytes().all(|c| c.is_ascii_uppercase())
}

/// `^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$`, at most 35 characters.
fn is_locale(locale: &str) -> bool {
    let mut subtags = locale.split('-');
    let language = subtags.next().unwrap_or_default();
    locale.len() <= 35
        && (2..=3).contains(&language.len())
        && language.bytes().all(|c| c.is_ascii_alphabetic())
        && subtags
            .all(|t| (2..=8).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_alphanumeric()))
}

impl ReceiptsService<'_> {
    /// Issues a receipt. `Ok` means it was created, or the same request was
    /// already stored under the same key. `currency` (ISO 4217, upper case) and
    /// `locale` (a BCP 47 tag) are required and checked before any request.
    /// Without `idempotency_key` the key is
    /// derived from `request.external_id` (`ext-` + 40 hex of its SHA-256); with
    /// neither, a validation error is returned before any request, because a
    /// random key would let a retry create a duplicate receipt.
    pub async fn create(
        &self,
        request: &CreateRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ReceiptRef> {
        if request.kind.is_unset() {
            return Err(Error::validation(
                "invalid receipts request: kind is required",
            ));
        }
        if !request.phone.is_empty() && request.miniapp_subject.is_some() {
            return Err(Error::validation(
                "invalid receipts request: set phone or miniapp_subject, not both",
            ));
        }
        if !is_currency(&request.currency) {
            return Err(Error::validation(
                "currency is required: an ISO 4217 code in upper case, such as USD",
            ));
        }
        if !is_locale(&request.locale) {
            return Err(Error::validation(
                "locale is required: a BCP 47 language tag, such as en-US",
            ));
        }
        let default_key = (!request.external_id.is_empty())
            .then(|| idempotency::idempotency_key_from_external_id(&request.external_id));
        self.write(
            BASE_PATH,
            request,
            CREATE_RESULT_OK,
            idempotency_key,
            default_key,
        )
        .await
    }

    /// Marks an invoice paid (idempotent by state). Without a key,
    /// `paid-<receipt_id>` is sent (`paid-ext-...` when only `external_id` is set).
    pub async fn mark_invoice_paid(
        &self,
        request: &MarkPaidRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ReceiptRef> {
        if !exactly_one(&request.receipt_id, &request.external_id) {
            return Err(Error::validation(
                "invalid receipts request: set exactly one of receipt_id or external_id",
            ));
        }
        let path = format!("{BASE_PATH}/invoices/mark-paid");
        let default_key = state_key("paid-", &request.receipt_id, &request.external_id);
        self.write(
            &path,
            request,
            MARK_PAID_RESULT_OK,
            idempotency_key,
            Some(default_key),
        )
        .await
    }

    /// Cancels an invoice (idempotent by state). Without a key,
    /// `cancel-<receipt_id>` is sent (`cancel-ext-...` when only `external_id` is set).
    pub async fn cancel_invoice(
        &self,
        request: &CancelRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ReceiptRef> {
        if !exactly_one(&request.receipt_id, &request.external_id) {
            return Err(Error::validation(
                "invalid receipts request: set exactly one of receipt_id or external_id",
            ));
        }
        let path = format!("{BASE_PATH}/invoices/cancel");
        let default_key = state_key("cancel-", &request.receipt_id, &request.external_id);
        self.write(
            &path,
            request,
            CANCEL_RESULT_OK,
            idempotency_key,
            Some(default_key),
        )
        .await
    }

    /// Reads a receipt by id. An unknown id (or another merchant's) is an
    /// HTTP 404 [`Error::Api`].
    pub async fn get(&self, receipt_id: &str) -> Result<Receipt> {
        if receipt_id.trim().is_empty() {
            return Err(Error::validation(
                "invalid receipts request: receipt_id is required",
            ));
        }
        let path = format!("{BASE_PATH}/get");
        self.read(&path, &ByReceiptId { receipt_id }).await
    }

    /// Reads a receipt by your external id.
    pub async fn get_by_external_id(&self, external_id: &str) -> Result<Receipt> {
        if external_id.trim().is_empty() {
            return Err(Error::validation(
                "invalid receipts request: external_id is required",
            ));
        }
        let path = format!("{BASE_PATH}/by-external-id");
        self.read(&path, &ByExternalId { external_id }).await
    }

    async fn read<B: Serialize>(&self, path: &str, body: &B) -> Result<Receipt> {
        let inner = &self.client.inner;
        let opts = RequestOpts {
            idempotency_key: None,
            retry_safe: true,
        };
        let out: ReceiptEnvelope = inner
            .core
            .do_json(&inner.receipts_tokens, path, body, &opts)
            .await?;
        match out.receipt {
            Some(r) if !r.id.is_empty() => Ok(r),
            _ => Err(Error::invalid_response(INVALID_RESPONSE)),
        }
    }

    async fn write<B: Serialize>(
        &self,
        path: &str,
        body: &B,
        ok_result: &str,
        idempotency_key: Option<&str>,
        default_key: Option<String>,
    ) -> Result<ReceiptRef> {
        let given = idempotency_key.map(str::trim).filter(|k| !k.is_empty());
        let key = match (given, default_key.as_deref()) {
            (Some(k), _) | (None, Some(k)) => {
                idempotency::resolve_key(Some(k), MAX_IDEMPOTENCY_KEY_LEN, INVALID_KEY)?
            }
            (None, None) => {
                return Err(Error::validation(
                    "invalid receipts request: set external_id or pass an idempotency key \
                     (create never generates a random key, a retry could duplicate the receipt)",
                ))
            }
        };
        let inner = &self.client.inner;
        let opts = RequestOpts {
            idempotency_key: Some(key),
            retry_safe: false,
        };
        let out: RefEnvelope = inner
            .core
            .do_json(&inner.receipts_tokens, path, body, &opts)
            .await
            .map_err(refusal)?;
        match out.receipt {
            Some(r) if out.result == ok_result && !r.id.is_empty() => Ok(r),
            _ => Err(Error::invalid_response(INVALID_RESPONSE)),
        }
    }
}

/// Turns a plain non-2xx answer carrying a `result` code into a refusal.
fn refusal(err: Error) -> Error {
    let Error::Api(api) = err else {
        return err;
    };
    if api.body.is_empty() {
        return Error::Api(api);
    }
    match serde_json::from_slice::<RefEnvelope>(&api.body) {
        Ok(env) if !env.result.is_empty() => Error::ReceiptResult(Box::new(
            ReceiptResultError::new(env.result, env.receipt, *api),
        )),
        _ => Error::Api(api),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_currency, is_locale};

    #[test]
    fn currency_and_locale_rules() {
        assert!(is_currency("USD"));
        for bad in ["", "usd", "US", "USDT", "U1D"] {
            assert!(!is_currency(bad), "{bad}");
        }
        for ok in ["en", "en-US", "zh-Hant-HK", "de-CH-1996", "ast"] {
            assert!(is_locale(ok), "{ok}");
        }
        let long = format!("en{}", "-abcdefgh".repeat(4));
        assert_eq!(long.len(), 38);
        for bad in [
            "",
            "e",
            "english",
            "en_US",
            "en-",
            "en--US",
            "en-U",
            "en-abcdefghi",
            &long,
        ] {
            assert!(!is_locale(bad), "{bad}");
        }
    }
}
