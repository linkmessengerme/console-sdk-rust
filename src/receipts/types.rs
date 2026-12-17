//! Online receipts contract. Money fields are `i64` minor units, decimal
//! strings on the wire. Responses never contain the recipient phone.

use crate::wire::{i64_string, is_zero, opt_i64_string, wire_enum};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

wire_enum! {
    /// Receipt kind.
    Kind {
        /// `RECEIPT_KIND_UNSPECIFIED` (rejected by `create`).
        Unspecified => "RECEIPT_KIND_UNSPECIFIED",
        /// A sale receipt.
        Sale => "RECEIPT_KIND_SALE",
        /// A refund of an earlier receipt (`ref_receipt_id`).
        Refund => "RECEIPT_KIND_REFUND",
        /// An invoice to be paid.
        Invoice => "RECEIPT_KIND_INVOICE",
    }
}

wire_enum! {
    /// How the receipt was or will be paid.
    PaymentMethod {
        /// `PAYMENT_METHOD_UNSPECIFIED`.
        Unspecified => "PAYMENT_METHOD_UNSPECIFIED",
        /// Cash to a courier.
        CashCourier => "PAYMENT_METHOD_CASH_COURIER",
        /// Card to a courier.
        CardCourier => "PAYMENT_METHOD_CARD_COURIER",
        /// Card online.
        CardOnline => "PAYMENT_METHOD_CARD_ONLINE",
        /// Link balance.
        LinkBalance => "PAYMENT_METHOD_LINK_BALANCE",
    }
}

/// `create` succeeded.
pub const CREATE_RESULT_OK: &str = "CREATE_RECEIPT_RESULT_CODE_OK";
/// `mark_invoice_paid` succeeded.
pub const MARK_PAID_RESULT_OK: &str = "MARK_INVOICE_PAID_RESULT_CODE_OK";
/// `cancel_invoice` succeeded.
pub const CANCEL_RESULT_OK: &str = "CANCEL_INVOICE_RESULT_CODE_OK";

/// A recipient addressed by Mini App id and the verified subject.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MiniappSubject {
    /// Mini app id.
    pub app_id: String,
    /// Verified user subject in that mini app.
    pub sub: String,
}

/// One receipt line. `unit_price` and `amount` are minor units.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Line {
    /// Item name.
    pub name: String,
    /// Optional pack description, for example `100 g`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pack: String,
    /// Quantity (may be fractional).
    pub qty: f64,
    /// Unit price in minor units.
    #[serde(with = "i64_string")]
    pub unit_price: i64,
    /// Line amount in minor units.
    #[serde(with = "i64_string")]
    pub amount: i64,
}

impl Line {
    /// A line with a name, quantity, unit price and amount.
    pub fn new(name: impl Into<String>, qty: f64, unit_price: i64, amount: i64) -> Self {
        Line {
            name: name.into(),
            pack: String::new(),
            qty,
            unit_price,
            amount,
        }
    }
}

/// How the receipt is or was paid.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PaymentInfo {
    /// Method.
    pub method: PaymentMethod,
    /// Optional label, for example `Visa 6411`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// Creates a receipt.
///
/// Set exactly one of `phone` (E.164, only for merchants allowed to send by
/// phone) or `miniapp_subject` for SALE and INVOICE; a REFUND goes to the
/// recipient of the original receipt and ignores both. `total` is optional
/// with `lines` (it must equal `sum(lines) + delivery_fee - discount`) and
/// required without them. `currency` and `locale` are required and always
/// sent; other empty strings and zero amounts are omitted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateRequest {
    /// Your id for the receipt (unique per merchant).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub external_id: String,
    /// Kind (required).
    pub kind: Kind,
    /// Recipient phone.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub phone: String,
    /// Recipient by Mini App subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub miniapp_subject: Option<MiniappSubject>,
    /// Your receipt number.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub number: String,
    /// ISO 4217 code in upper case, for example USD (required).
    pub currency: String,
    /// BCP 47 language tag of the receipt text, for example en-US (required).
    pub locale: String,
    /// Lines.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Line>,
    /// Delivery fee in minor units (omitted when 0).
    #[serde(with = "i64_string", skip_serializing_if = "is_zero")]
    pub delivery_fee: i64,
    /// Discount in minor units (omitted when 0).
    #[serde(with = "i64_string", skip_serializing_if = "is_zero")]
    pub discount: i64,
    /// Payment details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment: Option<PaymentInfo>,
    /// Purpose text.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    /// The original receipt of a refund.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ref_receipt_id: String,
    /// Invoice due time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub due_at: Option<OffsetDateTime>,
    /// Total in minor units (optional with lines).
    #[serde(with = "opt_i64_string", skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
}

impl CreateRequest {
    /// A request of `kind`.
    pub fn new(kind: Kind) -> Self {
        CreateRequest {
            kind,
            ..Self::default()
        }
    }

    /// Sets your external id.
    pub fn external_id(mut self, external_id: impl Into<String>) -> Self {
        self.external_id = external_id.into();
        self
    }

    /// Sets the currency: an ISO 4217 code in upper case, for example USD.
    pub fn currency(mut self, currency: impl Into<String>) -> Self {
        self.currency = currency.into();
        self
    }

    /// Sets the BCP 47 language tag of the receipt text, for example en-US.
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = locale.into();
        self
    }

    /// Addresses the recipient by phone.
    pub fn phone(mut self, phone: impl Into<String>) -> Self {
        self.phone = phone.into();
        self
    }

    /// Addresses the recipient by Mini App subject.
    pub fn miniapp_subject(mut self, app_id: impl Into<String>, sub: impl Into<String>) -> Self {
        self.miniapp_subject = Some(MiniappSubject {
            app_id: app_id.into(),
            sub: sub.into(),
        });
        self
    }

    /// Adds a line.
    pub fn line(mut self, line: Line) -> Self {
        self.lines.push(line);
        self
    }

    /// Sets the total.
    pub fn total(mut self, total: i64) -> Self {
        self.total = Some(total);
        self
    }
}

/// Marks an invoice paid. Set exactly one of `receipt_id` or `external_id`.
/// `paid_at: None` means now. Idempotent by state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MarkPaidRequest {
    /// Receipt id.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub receipt_id: String,
    /// Your external id.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub external_id: String,
    /// How it was paid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment: Option<PaymentInfo>,
    /// Payment time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub paid_at: Option<OffsetDateTime>,
}

/// Cancels an invoice. Set exactly one of `receipt_id` or `external_id`.
/// Idempotent by state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CancelRequest {
    /// Receipt id.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub receipt_id: String,
    /// Your external id.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub external_id: String,
    /// Reason.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Short view returned by the write routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ReceiptRef {
    /// Receipt id.
    pub id: String,
    /// Number.
    pub number: String,
    /// Kind.
    pub kind: Kind,
    /// `paid`, `awaiting`, `cancelled`, `expired`, `declined` or `refunded`.
    pub state: String,
    /// Revision.
    pub revision: u32,
    /// `pending`, `awaiting_consent`, `queued`, `sent`, `delivered`, `read` or `failed`.
    pub delivery_status: String,
    /// Public verification URL (empty for test receipts).
    pub verify_url: String,
    /// Issue time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub issued_at: Option<OffsetDateTime>,
}

/// The merchant's read view of a receipt.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Receipt {
    /// Receipt id.
    pub id: String,
    /// Your external id.
    pub external_id: String,
    /// Number.
    pub number: String,
    /// Kind.
    pub kind: Kind,
    /// State.
    pub state: String,
    /// Revision.
    pub revision: u32,
    /// Delivery status.
    pub delivery_status: String,
    /// Why delivery failed (for example `PRICE_NOT_SET`); empty otherwise.
    pub delivery_error: String,
    /// Public verification URL.
    pub verify_url: String,
    /// Issue time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub issued_at: Option<OffsetDateTime>,
    /// ISO 4217 currency code, for example USD.
    pub currency: String,
    /// Total in minor units.
    #[serde(with = "i64_string")]
    pub total: i64,
    /// Refunded total in minor units.
    #[serde(with = "i64_string")]
    pub refunded_total: i64,
    /// Invoice due time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub due_at: Option<OffsetDateTime>,
    /// Payment time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub paid_at: Option<OffsetDateTime>,
    /// Lines.
    pub lines: Vec<Line>,
}
