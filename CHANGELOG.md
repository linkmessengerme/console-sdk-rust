# Changelog

## 0.5.0 — Unreleased

First release of the Rust SDK, with feature parity with the Go, Node and Python
SDKs 0.4.0 plus online receipts and the Login `device_trust` claim.

Receipts never use a random idempotency key: `create` needs a key or an `external_id` (key `ext-` + 40 hex of
SHA-256), mark-paid/cancel default to `paid-<id>` / `cancel-<id>`; unknown receipt kinds are kept.

The first version is 0.5.0 so that it matches the Go, Node and Python SDKs release that adds receipts.

- `Client::from_file`, `Client::from_json`, `Client::builder` and
  `ClientOptions` (base URL override, custom `reqwest::Client`, timeout, retry
  policy, User-Agent suffix); `credentials_info()` without the key.
- OAuth2 `client_credentials` with an Ed25519 `private_key_jwt` assertion;
  lazily minted, separately cached app tokens per scope (`otp`, `payments`,
  `receipts`), re-minted once after a `401`.
- OTP: `client.otp().send` with phone normalization, locale, template and
  variables, and an `Idempotency-Key` on every call.
- Login and Mini Apps UserInfo with the user bearer only (no retries, redirects,
  cookies or caching), optional expected-subject binding and bounded answers.
- `LoginClient::verify_id_token`: EdDSA/JWKS verification with issuer,
  audience/`azp`, time and nonce checks before any network request, a shared
  five-minute key cache with coalesced loads and refetch limits, and
  `IdTokenClaims::device_trust` (`verified`, `unlocked`, `mismatch`, `none`).
- Mini Apps merchant payments: create, read, lookup by merchant reference,
  cancel and record fulfillment, with typed contract enums (unknown values kept),
  lossless int64 wire strings and RFC 3339 timestamps with nanoseconds.
  Business results are returned, never retried.
- Online receipts: `create`, `get`, `get_by_external_id`, `mark_invoice_paid`,
  `cancel_invoice`; caller or derived (never random) `Idempotency-Key` (at most
  128 characters); refusals as `Error::ReceiptResult` with a `ReceiptRefusal` code.
- Receipts are in beta: they work once Link enables them for your project;
  until then every call is refused with `ReceiptRefusal::MerchantNotEnabled`.
- `receipts().create` requires `currency` (ISO 4217, upper case, for example
  `USD`) and `locale` (BCP 47, for example `en-US`) and returns
  `Error::Validation` without them, before any request; both are always sent.
- A business refusal (a non-2xx answer with a `result` code and no error
  `code`) is final and never retried, even with HTTP 429 or 503; gateway errors
  without a result code (408, 429, 5xx, in-progress idempotency conflicts) are
  still retried with the same key.
- Examples `receipts_create_sale`, `receipts_refund` and `receipts_invoice`
  replace the single `receipts` example.
- Retries with exponential backoff and jitter for idempotent calls (connection
  errors, 408, 429, 5xx, in-progress idempotency conflicts), same key and body.
  `max_retries` is capped at `RetryConfig::MAX_RETRIES` (10); a call always
  sends at least one request.
- Hardening: `Debug` never prints the private key or app tokens (including
  `ClientBuilder`); a JSON `null` in key-file or token-response fields counts as
  absent; a huge or negative `expires_in` is clamped (app tokens are cached for
  at most 24 hours) and never panics.
- Typed `Error` (`Config`, `Validation`, `InvalidResponse`, `Connection`, `Api`,
  `Authentication`, `Idempotency`, `RateLimit`, `ReceiptResult` and the Login
  variants) with OTP-envelope and ProtoJSON error decoding.
