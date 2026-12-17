# Link Console Rust SDK

Official Rust server SDK for Link Developer Platform APIs: OTP delivery, Login
with Link, Mini Apps UserInfo, Mini Apps merchant payments and online receipts.

The SDK authenticates with OAuth2 `client_credentials` using a `private_key_jwt`
client assertion (Ed25519), mints and caches short-lived app tokens per scope,
sends the gateway headers, handles idempotency keys and retries, and maps API
failures to a typed `Error`.

- Async API on [tokio](https://tokio.rs) with `reqwest` (rustls, no OpenSSL).
- `Client` is `Send + Sync` and cheap to clone (an `Arc` inside): build one at
  startup and share it.
- Minimum supported Rust version: 1.75 (the committed `Cargo.lock` is resolved
  for it; see `.cargo/config.toml`).

## Install

```toml
[dependencies]
link-console-sdk = "0.5"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Quickstart

```rust,no_run
use link_console_sdk::otp::{locale, SendRequest};
use link_console_sdk::Client;

#[tokio::main]
async fn main() -> Result<(), link_console_sdk::Error> {
    let client = Client::from_file("link-oauth-client.json")?;

    let sent = client
        .otp()
        .send(
            &SendRequest::new("+85251234567", "123456").locale(locale::EN),
            Some("signup:user-123:attempt-1"),
        )
        .await?;
    println!("request_id={} status={}", sent.request_id, sent.status);
    Ok(())
}
```

## Credentials file

When you create (or rotate) an OAuth client in Link Console, you download a JSON
key-file:

```json
{
  "type": "link_oauth_client",
  "client_id": "your-client-id",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
  "token_url": "https://api.example.com/oauth/v1/token",
  "api_base_url": "https://api.example.com",
  "issuer": "https://api.example.com",
  "environment": "live",
  "project_id": "my-project-a1b2c3"
}
```

- `private_key` is a PKCS#8 Ed25519 private key in PEM form. It is issued once;
  Console keeps only the public key. Treat it like a password.
- `token_url` and `issuer` are optional: they default to
  `<api_base_url>/oauth/v1/token` and `api_base_url`.
- The SDK never logs or prints `private_key`, and errors never include it.
  The `Debug` output of every SDK type (including `ClientBuilder`) redacts the
  key and cached app tokens.
- A JSON `null` in a key-file field counts as absent (`token_url` and `issuer`
  are then derived from `api_base_url`).
- `client.credentials_info()` returns the type, client id, project id,
  environment and API base URL (never the key).

Constructors:

```rust,no_run
# fn run() -> Result<(), link_console_sdk::Error> {
use link_console_sdk::{Client, ClientOptions};
use std::time::Duration;

// From a file path, or from the file contents.
let client = Client::from_file("link-oauth-client.json")?;
let json = std::fs::read("link-oauth-client.json").unwrap();
let client = Client::from_json(&json)?;

// With options. A base URL override replaces api_base_url and token_url; the
// issuer (the token audience) is kept from the key-file.
let client = Client::from_file_with(
    "link-oauth-client.json",
    ClientOptions::new().base_url("https://api.example.com"),
)?;

// Programmatic: client id + PEM private key + base URL.
let client = Client::builder(
    "your-client-id",
    std::env::var("LINK_PRIVATE_KEY").unwrap_or_default(),
    "https://api.example.com",
)
.timeout(Duration::from_secs(10))
.build()?;
# Ok(()) }
```

### App token flow

On the first call of a scope (and when the cached token is near expiry, or after
a `401`), the SDK signs a short-lived client assertion with your Ed25519 key
(`{"alg":"EdDSA","typ":"JWT"}`, `iss`=`sub`=client id, `aud`=issuer, 5-minute
lifetime, random `jti`), exchanges it at `token_url` with the
`client_credentials` grant, and caches the token until 30 seconds before it
expires. Each scope (`otp`, `payments`, `receipts`) has its own lazily minted
token, so an OTP-only client never needs the payments scope. On a `401` the
SDK mints a new token for that scope and resends once.

## OTP

```rust,no_run
# async fn run(client: link_console_sdk::Client) -> Result<(), link_console_sdk::Error> {
use link_console_sdk::otp::{locale, SendRequest};

let request = SendRequest::new("85251234567", "123456") // sent as "+85251234567"
    .locale(locale::EN)                  // optional; auto-detected from the phone
    .template_id("tpl_a1b2c3d4e5f6g7h8") // optional; the project default otherwise
    .variable("name", "Alex");           // optional; {{code}} is filled for you
let sent = client.otp().send(&request, Some("signup:user-123:attempt-1")).await?;
println!("{} {} {}", sent.status, sent.template_used, sent.locale_used);
# Ok(()) }
```

The phone (8-15 digits, with or without `+`) and the code (4-10 latin letters
or digits) are checked before any request. Locales: `locale::RU`, `EN`, `KK`,
`UZ`. The response reports `template_used` (a template id or `fallback`) and
`locale_used`.

## Login and Mini Apps UserInfo

Use a **user access token** supplied per call:

```rust,no_run
# async fn run(client: link_console_sdk::Client, login_access_token: &str, ma_token: &str, session_sub: &str) -> Result<(), link_console_sdk::Error> {
// Login: the access token from the user's completed Login authorization.
let info = client
    .login()
    .get_user_info(login_access_token, Some(session_sub)) // optional session binding
    .await?;
if let Some(phone) = &info.phone_number {
    // Use the phone for the authorized operation; do not log it.
    let _ = phone;
}

// Mini Apps: the ma_ token returned by LinkMiniApp.init().
let mini = client.mini_apps().get_user_info(ma_token, Some(session_sub)).await?;
# let _ = mini; Ok(()) }
```

UserInfo calls `GET /oauth/v1/userinfo` or `GET /miniapps/v1/userinfo` at the
configured `api_base_url` using only the supplied bearer: no app token, no
retries, no redirects, no cookies, no caching. The origin must be HTTPS (HTTP is
allowed only on loopback for development), with no path prefix, query,
credentials or fragment. Answers must be `application/json`, valid UTF-8 and at
most 64 KiB. `phone_number` is `None` when unavailable; `phone_number_verified`
is dropped when there is no phone (absence is not `false`). Login returns
`name`, `preferred_username`, `picture`; Mini Apps returns an optional
`profile` (`name`, `username`, `avatar_url`).

A different `sub` than `expected_subject`, a malformed phone or a malformed body
is `Error::InvalidResponse`; a rejected token is `Error::Authentication`
(`INVALID_TOKEN` for 401, `INSUFFICIENT_SCOPE` for 403). Error messages never
include the token or response data.

## Verify a Login ID token on your backend

`LoginClient` needs no app private key:

```rust,no_run
# async fn run(id_token: &str, saved_nonce: &str, access_token: &str) -> Result<(), link_console_sdk::Error> {
use link_console_sdk::{device_trust, LoginClient, LoginConfig};

// Reuse one LoginClient; configure only your backend's Login client IDs.
let login = LoginClient::new(
    LoginConfig::new(
        "https://api-sdk.linkmessenger.me",
        ["YOUR_IOS_LOGIN_CLIENT_ID", "YOUR_ANDROID_LOGIN_CLIENT_ID"],
    )
    .api_base_url("https://api-sdk-fr.linkmessenger.me"), // optional regional origin
)?;

// saved_nonce was created by YOUR backend before sign-in and is consumed once.
let identity = login.verify_id_token(id_token, saved_nonce).await?;
let profile = login.get_user_info(access_token, Some(&identity.subject)).await?;
if identity.device_trust != device_trust::VERIFIED {
    // sign the person in, but treat the device as unverified
}
# let _ = profile; Ok(()) }
```

`verify_id_token` checks the EdDSA signature and `kid`, the configured issuer,
exactly one allowed audience with matching `azp`, the subject,
`iat`/`exp`/optional `nbf` (30-second tolerance), the expected nonce (constant
time) and the absence of `token_use`; it rejects `crit`, `jku`, `jwk`, `x5u`,
`x5c` and `b64` headers. Claims are checked before any network request. It
returns `IdTokenClaims` with `issuer`, `subject`, `client_id`, `nonce`,
`issued_at`, `expires_at` and `device_trust`.

`device_trust` is Link's view of the device that signed in when device
attestation is on for the application: `verified`, `unlocked` (Android with an
unlocked bootloader), `mismatch` (a genuine attestation of a different app) or
`none` (nothing is known). It is empty while attestation is off; a malformed
claim is empty and never rejects a token.

Signing keys come only from `<api_base_url>/.well-known/openid-configuration`
and its `jwks_uri` (which must be `<api_base_url>/oauth/v1/jwks.json`). Keys
are cached for five minutes, loads are coalesced, an unknown `kid` refetches at
most every 30 seconds and a failed load can retry after one second. Requests
time out after at most five seconds. Errors: `Error::InvalidIdToken`,
`Error::LoginKeySource`, `Error::InvalidLoginConfig`.

Generate the nonce on your backend (32 random bytes, unpadded base64url
recommended; 32-256 base64url characters are accepted), save it in a
short-lived one-use challenge and pass it to native sign-in. The SDK compares
the nonce; your backend must atomically consume the challenge.

## Mini Apps merchant payments

```rust,no_run
# async fn run(client: link_console_sdk::Client, app_id: String, op: String, buyer: String) -> Result<(), link_console_sdk::Error> {
use link_console_sdk::payments::*;

let created = client
    .payments()
    .create_order(&CreateOrderRequest {
        app_id: app_id.clone(),
        operation_id: op, // a persisted lowercase UUID
        merchant_order_id: "order-1".into(),
        buyer_sub: buyer, // from your verified Mini App session
        product: Some(ProductSnapshot {
            sku: "coins-100".into(),
            version: 1,
            name: "100 coins".into(),
            kind: ProductKind::Consumable,
        }),
        payment: Some(PaymentTerms {
            amount_minor: 1250,
            currency: "XTS".into(),       // enabled for your Mini App
            method: "test_method".into(), // enabled for your Mini App
        }),
        test_outcome: Some(TestOutcome::Success), // Test only
    })
    .await?;
if created.result != CreateOrderResultCode::Ok {
    // A business refusal; checkout can be None.
}
let order_id = created.checkout.and_then(|c| c.order).map(|o| o.order_id).unwrap_or_default();
let current = client
    .payments()
    .get_order(&GetOrderRequest::new(&app_id, &order_id))
    .await?;
# let _ = current; Ok(()) }
```

| Method | Path suffix after `/sdk/v1/miniapps/payments/orders` |
| --- | --- |
| `create_order` | empty |
| `get_order` | `/get` |
| `get_order_by_merchant_reference` | `/by-merchant-reference` |
| `cancel_order` | `/cancel` |
| `record_fulfillment` | `/fulfillment` |

```rust,no_run
# async fn run(client: link_console_sdk::Client, paid: link_console_sdk::payments::Order, op: String, receipt_id: String) -> Result<(), link_console_sdk::Error> {
use link_console_sdk::payments::*;

// Only after a PAID order and your durable grant/receipt transaction committed:
let product = paid.product.clone().unwrap_or_default();
let ack = client
    .payments()
    .record_fulfillment(&RecordFulfillmentRequest {
        app_id: paid.app_id.clone(),
        order_id: paid.order_id.clone(),
        operation_id: op,
        receipt_id,
        sku: product.sku,
        product_version: product.version,
        buyer_sub: paid.buyer_sub.clone(),
    })
    .await?;
if ack.result != RecordFulfillmentResultCode::Ok {
    // reconcile; do not grant again
}
# Ok(()) }
```

- Payments lazily request **only `scope=payments`**, with a separate token
  cache. Mini App payment access is a separate per-app Test/Live grant.
- int64 amounts, versions and revisions are native `i64`, decimal strings on the
  wire (values up to `i64::MAX` are lossless; plain JSON numbers are tolerated).
  Timestamps are `time::OffsetDateTime` (RFC 3339, nanoseconds kept).
- Enums keep the exact `*_RESULT_CODE_*` / `ORDER_STATUS_*` wire values; values
  this SDK version does not know decode to `Unknown(String)`.
- Persist the complete mutation request **before** sending it, with a nonzero
  UUID `operation_id`; reuse it unchanged after timeouts or restarts. Payments
  use body-level idempotency (no `Idempotency-Key` header), so all five methods
  use the transient retry policy. Invalid operation ids, a missing product or
  payment, a non-positive version or amount are rejected before any request.
- HTTP 200 is not a purchase: inspect `result`. Business refusals are returned,
  never turned into errors or retried. `checkout` can be absent on a create
  refusal, `order` on a cancel/fulfillment idempotency conflict.
- Cancellation is not a refund. Poll the order for authoritative state.
  `record_fulfillment` records a grant you already committed; it does not grant
  the item.

## Online receipts

**Beta.** Receipts work once Link enables them for your project; until then
every call is refused with `ReceiptRefusal::MerchantNotEnabled`. Test
credentials issue test receipts, which have no public check page. Sending by
phone needs a separate permission (`ReceiptRefusal::PhoneSendNotAllowed`); a
receipt sent by phone waits in `awaiting_consent` until the buyer allows
receipts from you. Delivery is asynchronous: the delivery status goes through
`pending`, `awaiting_consent`, `queued`, `sent`, `delivered`, `read` or
`failed`.

`client.receipts()` lazily requests **only `scope=receipts`**.

```rust,no_run
# async fn run(client: link_console_sdk::Client) -> Result<(), link_console_sdk::Error> {
use link_console_sdk::receipts::{CreateRequest, Kind, Line, ReceiptRefusal};

let request = CreateRequest::new(Kind::Sale)
    .external_id("order-42")
    .phone("+15555550100") // or .miniapp_subject(app_id, verified_sub)
    .currency("USD")
    .locale("en-US")
    .line(Line::new("Green tea", 2.0, 450, 900));
match client.receipts().create(&request, None).await {
    Ok(receipt) => println!("{} {}", receipt.id, receipt.delivery_status),
    Err(e) if e.receipt_refusal() == Some(ReceiptRefusal::RecipientNotFound) => {
        // the recipient is not a Link user
    }
    Err(e) => return Err(e),
}

let current = client.receipts().get_by_external_id("order-42").await?;
println!("{} {} {}", current.total, current.currency, current.delivery_error);
# Ok(()) }
```

- `currency` (an ISO 4217 code in upper case, such as `USD`) and `locale` (a
  BCP 47 language tag, such as `en-US`) are required; without them `create`
  returns `Error::Validation` before any request.
- `get(receipt_id)` and `get_by_external_id(external_id)` return `Receipt`
  (including `delivery_status` and `delivery_error`, for example
  `PRICE_NOT_SET`); an unknown id is an HTTP 404 `Error::Api`.
- `mark_invoice_paid(&MarkPaidRequest, key)` and
  `cancel_invoice(&CancelRequest, key)` take exactly one of `receipt_id` or
  `external_id`.
- Money fields are `i64` minor units (decimal strings on the wire); `qty` is a
  number; `delivery_fee` and `discount` are omitted when 0 and `total` when
  `None`. Responses never contain the recipient phone.
- `create`, `mark_invoice_paid` and `cancel_invoice` always send an
  `Idempotency-Key` (1-128 letters, digits, `_`, `-`, `:`); the SDK never
  invents a random one, so a retry cannot silently create a duplicate receipt.
  `create` needs your key or an `external_id`: with only `external_id` the key
  is `ext-` plus the first 40 hex characters of the SHA-256 of the external id
  (`idempotency_key_from_external_id`; for `order-42`:
  `ext-3bf8b157c4238eefe5ae4a66eca81c6b887d4dce`); with neither it returns a
  validation error before any request. Without a key, mark-paid sends
  `paid-<receipt_id>` and cancel `cancel-<receipt_id>` (`paid-ext-...` /
  `cancel-ext-...` when only `external_id` is set). The server stores the create
  key for 24 hours; mark-paid and cancel are idempotent by state.
- Refusals are `Error::ReceiptResult(ReceiptResultError)` with the full wire
  `result`, the `short_code`, `refusal: Option<ReceiptRefusal>`, the HTTP status,
  request id and the receipt when attached: `IdempotencyConflict`,
  `RecipientNotFound`, `RecipientLimit`, `MerchantNotEnabled`,
  `PhoneSendNotAllowed`, `MiniappNotInProject`, `InvalidTotals`, `RefNotFound`,
  `RefundExceedsTotal`, `SenderNotReady` (create) and `NotFound`, `NotInvoice`,
  `InvoiceClosed` (mark-paid, cancel). A refusal is final and is never retried,
  even with HTTP 429 or 503 (`RecipientLimit`, `SenderNotReady`): try again
  later with the same key. Gateway errors without a result code (408, 429, 5xx)
  are retried with the same key. An `Error::Api` with HTTP 409 and no result
  code means the receipt cannot be changed any more (its refund limit is
  reached). Authentication and transport errors keep their usual variants.
- Examples: [receipts_create_sale](examples/receipts_create_sale.rs),
  [receipts_refund](examples/receipts_refund.rs) and
  [receipts_invoice](examples/receipts_invoice.rs).

## Idempotency

OTP and receipts writes send `Idempotency-Key`; payments use their required
`operation_id`. Pass a stable business key for retries that can happen outside
the current process (for example after a restart):

```rust,no_run
# async fn run(client: link_console_sdk::Client, request: link_console_sdk::otp::SendRequest) -> Result<(), link_console_sdk::Error> {
client.otp().send(&request, Some("signup:user-123:attempt-1")).await?;
# Ok(()) }
```

Without a key the SDK generates a UUIDv4 (`link_console_sdk::new_idempotency_key()`)
for an OTP call (receipts derive their keys, see above) and reuses it across its own retries. Keys must match
`^[A-Za-z0-9_\-:]{1,255}$` (128 characters at most for receipts).

## Errors

Every call returns `Result<T, link_console_sdk::Error>`:

| Variant | Meaning |
| --- | --- |
| `Config` | invalid key-file, options or origin (before any request) |
| `Validation` | invalid input: phone, code, key, request, token (before any request) |
| `Connection` | no HTTP response: network failure or timeout (`is_timeout()`) |
| `Api(ApiError)` | non-2xx answer |
| `Authentication(ApiError)` | `INVALID_TOKEN`, `INSUFFICIENT_SCOPE`, `ERROR_CODE_UNAUTHENTICATED`, `ERROR_CODE_PERMISSION_DENIED`, token endpoint refusals |
| `Idempotency(ApiError)` | `IDEMPOTENCY_KEY_CONFLICT` |
| `RateLimit(RateLimitError)` | `TOO_MANY_REQUESTS`, `ERROR_CODE_RATE_LIMITED` (`retry_after`) |
| `ReceiptResult(ReceiptResultError)` | receipts refusal |
| `InvalidResponse` | a 2xx answer that does not match the contract |
| `InvalidIdToken`, `LoginKeySource`, `InvalidLoginConfig` | Login ID token verification |

```rust,no_run
# fn handle(err: link_console_sdk::Error) {
if err.is_rate_limit() {
    // retry later
} else if err.is_authentication() {
    // credentials, scope or token problem
} else if let Some(api) = err.api_error() {
    eprintln!("code={:?} status={} request_id={:?}", api.code, api.status_code, api.request_id);
}
# }
```

`ApiError` carries `status_code`, `code`, `message` (the HTTP reason phrase when
the body has none), `details` (for ProtoJSON errors: `trace_id`,
`field_violations`, `rate_limit`), `request_id` (`X-Request-Id`, else the body
`request_id`) and the raw `body` (at most 1 MiB). Messages never contain tokens,
private keys, phone numbers or response bodies.

## HTTP client, timeouts and retries

```rust,no_run
# fn run() -> Result<(), link_console_sdk::Error> {
use link_console_sdk::{Client, ClientOptions, RetryConfig};
use std::time::Duration;

let http = reqwest::Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .unwrap();
let client = Client::from_file_with(
    "link-oauth-client.json",
    ClientOptions::new()
        .http_client(http)               // proxies, TLS roots, connection pool
        .timeout(Duration::from_secs(5)) // per request, default 10 s
        .retry(RetryConfig {
            max_retries: 3,                          // default 2, at most 10
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
        })
        .user_agent_suffix("my-backend/1.2"),
)?;
# let _ = client; Ok(()) }
```

- The SDK's own HTTP client never follows redirects and never stores cookies.
  Build a custom client with `redirect(Policy::none())` too.
- Retries apply only to calls with an idempotency key (OTP, receipts writes) or
  a retry-safe body (payments, receipts reads): connection errors, HTTP 408,
  429, 500, 502, 503, 504 and a 409 `IDEMPOTENCY_KEY_CONFLICT` with
  `details.reason = "request_in_progress"`. A business refusal (a body with a
  `result` code and no error `code`, such as a receipts `RecipientLimit`) is
  final and never retried, even with HTTP 429 or 503. The same key and an
  identical body are sent each time. Backoff: `d = min(initial * 2^(attempt-1), max)`, sleep
  `d/2 + random[0, d/2)`. `ClientOptions::no_retries()` disables retries.
- User-Agent: `link-console-sdk-rust/0.5.0` plus your suffix.

## Examples

Examples read configuration from the environment:

```sh
LINK_KEY_FILE=link-oauth-client.json LINK_PHONE=+85251234567 cargo run --example send_otp
LINK_KEY_FILE=./<client_id>.json cargo run --example receipts_create_sale
LINK_KEY_FILE=./<client_id>.json LINK_RECEIPT_ID=<receipt id> cargo run --example receipts_refund
LINK_KEY_FILE=./<client_id>.json cargo run --example receipts_invoice
cargo run --example miniapp_payments   # see the variables at the top of the file
```

| Example | What it shows |
| --- | --- |
| `send_otp` | Send a one-time code. |
| `receipts_create_sale` | Send a sale receipt and read it back (beta). |
| `receipts_refund` | Refund part of an issued receipt (beta). |
| `receipts_invoice` | Issue an invoice and mark it paid (beta). |
| `miniapp_payments` | Mini Apps merchant payments lifecycle (Test credentials only). |

`LINK_API_BASE_URL` optionally overrides the API URL of the receipts examples,
for example a local mock server. Use a Test key-file for receipts while you
integrate; the payments example refuses a key-file whose environment is not
`test`. `cargo build --examples` compiles them all.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Tests run against a real local HTTP server on `127.0.0.1` and need no network.
The payments contract fixture lives in `tests/fixtures/`.

## License

MIT, see [LICENSE](LICENSE).
