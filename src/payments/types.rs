//! Mini Apps merchant API contract (ProtoJSON: snake_case names, full enum
//! strings, int64 as decimal strings, RFC 3339 timestamps).

use crate::wire::{i64_string, wire_enum};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

wire_enum! {
    /// Result of [`create_order`](super::PaymentsService::create_order).
    CreateOrderResultCode {
        /// `CREATE_ORDER_RESULT_CODE_UNSPECIFIED`.
        Unspecified => "CREATE_ORDER_RESULT_CODE_UNSPECIFIED",
        /// The order was created; `checkout` is present.
        Ok => "CREATE_ORDER_RESULT_CODE_OK",
        /// The mini app has no approved payment access for this environment.
        PaymentAccessNotApproved => "CREATE_ORDER_RESULT_CODE_PAYMENT_ACCESS_NOT_APPROVED",
        /// The payment access was revoked.
        PaymentAccessRevoked => "CREATE_ORDER_RESULT_CODE_PAYMENT_ACCESS_REVOKED",
        /// The payment method is not available.
        MethodNotAvailable => "CREATE_ORDER_RESULT_CODE_METHOD_NOT_AVAILABLE",
        /// The operation id was used with a different request.
        IdempotencyConflict => "CREATE_ORDER_RESULT_CODE_IDEMPOTENCY_CONFLICT",
    }
}

wire_enum! {
    /// Result of [`cancel_order`](super::PaymentsService::cancel_order).
    CancelOrderResultCode {
        /// `CANCEL_ORDER_RESULT_CODE_UNSPECIFIED`.
        Unspecified => "CANCEL_ORDER_RESULT_CODE_UNSPECIFIED",
        /// Cancelled now.
        Ok => "CANCEL_ORDER_RESULT_CODE_OK",
        /// The order already expired.
        OrderExpired => "CANCEL_ORDER_RESULT_CODE_ORDER_EXPIRED",
        /// The order is already paid (cancellation is not a refund).
        AlreadyPaid => "CANCEL_ORDER_RESULT_CODE_ALREADY_PAID",
        /// The operation id was used with a different request; `order` may be absent.
        IdempotencyConflict => "CANCEL_ORDER_RESULT_CODE_IDEMPOTENCY_CONFLICT",
        /// A payment attempt is in progress.
        AttemptInProgress => "CANCEL_ORDER_RESULT_CODE_ATTEMPT_IN_PROGRESS",
        /// The order was already cancelled.
        Cancelled => "CANCEL_ORDER_RESULT_CODE_CANCELLED",
    }
}

wire_enum! {
    /// Result of [`record_fulfillment`](super::PaymentsService::record_fulfillment).
    RecordFulfillmentResultCode {
        /// `RECORD_FULFILLMENT_RESULT_CODE_UNSPECIFIED`.
        Unspecified => "RECORD_FULFILLMENT_RESULT_CODE_UNSPECIFIED",
        /// Recorded.
        Ok => "RECORD_FULFILLMENT_RESULT_CODE_OK",
        /// The operation id was used with a different request; `order` may be absent.
        IdempotencyConflict => "RECORD_FULFILLMENT_RESULT_CODE_IDEMPOTENCY_CONFLICT",
        /// A different fulfillment is already recorded: reconcile, do not grant again.
        FulfillmentConflict => "RECORD_FULFILLMENT_RESULT_CODE_FULFILLMENT_CONFLICT",
    }
}

wire_enum! {
    /// Order environment (from the server token, never from the request).
    Environment {
        /// `ENVIRONMENT_UNSPECIFIED`.
        Unspecified => "ENVIRONMENT_UNSPECIFIED",
        /// Test.
        Test => "ENVIRONMENT_TEST",
        /// Live.
        Live => "ENVIRONMENT_LIVE",
    }
}

wire_enum! {
    /// Product kind.
    ProductKind {
        /// `PRODUCT_KIND_UNSPECIFIED`.
        Unspecified => "PRODUCT_KIND_UNSPECIFIED",
        /// Can be bought repeatedly.
        Consumable => "PRODUCT_KIND_CONSUMABLE",
        /// Bought once.
        NonConsumable => "PRODUCT_KIND_NON_CONSUMABLE",
    }
}

wire_enum! {
    /// Simulated outcome for Test orders (omit for Live).
    TestOutcome {
        /// `TEST_OUTCOME_UNSPECIFIED`.
        Unspecified => "TEST_OUTCOME_UNSPECIFIED",
        /// The payment succeeds.
        Success => "TEST_OUTCOME_SUCCESS",
        /// Insufficient funds.
        Insufficient => "TEST_OUTCOME_INSUFFICIENT",
        /// The payment is delayed.
        Delayed => "TEST_OUTCOME_DELAYED",
    }
}

wire_enum! {
    /// Order status.
    OrderStatus {
        /// `ORDER_STATUS_UNSPECIFIED`.
        Unspecified => "ORDER_STATUS_UNSPECIFIED",
        /// Open for payment.
        Open => "ORDER_STATUS_OPEN",
        /// A payment attempt is being processed.
        Processing => "ORDER_STATUS_PROCESSING",
        /// Paid.
        Paid => "ORDER_STATUS_PAID",
        /// Cancelled.
        Cancelled => "ORDER_STATUS_CANCELLED",
        /// Expired.
        Expired => "ORDER_STATUS_EXPIRED",
    }
}

wire_enum! {
    /// Fulfillment status.
    FulfillmentStatus {
        /// `FULFILLMENT_STATUS_UNSPECIFIED`.
        Unspecified => "FULFILLMENT_STATUS_UNSPECIFIED",
        /// No fulfillment requested yet.
        NotRequested => "FULFILLMENT_STATUS_NOT_REQUESTED",
        /// Fulfillment pending.
        Pending => "FULFILLMENT_STATUS_PENDING",
        /// Fulfilled.
        Fulfilled => "FULFILLMENT_STATUS_FULFILLED",
    }
}

/// Creates an order. Persist the request (with its operation UUID) before
/// sending; after an uncertain result, retry it unchanged.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateOrderRequest {
    /// Mini app id.
    pub app_id: String,
    /// Persisted lowercase UUID identifying this create operation.
    pub operation_id: String,
    /// Your order reference.
    pub merchant_order_id: String,
    /// Buyer subject from your verified Mini App backend session.
    pub buyer_sub: String,
    /// Backend-computed product snapshot (required).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<ProductSnapshot>,
    /// Backend-computed price (required).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment: Option<PaymentTerms>,
    /// Test outcome (Test only; omit for Live).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_outcome: Option<TestOutcome>,
}

/// Answer of `create_order`. Inspect `result`: HTTP 200 is not a purchase.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct CreateOrderResponse {
    /// Business result.
    pub result: CreateOrderResultCode,
    /// Present on `Ok`; may be absent on a refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkout: Option<Checkout>,
}

/// Reads an order by id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GetOrderRequest {
    /// Mini app id.
    pub app_id: String,
    /// Order id.
    pub order_id: String,
}

impl GetOrderRequest {
    /// A request for `order_id` of `app_id`.
    pub fn new(app_id: impl Into<String>, order_id: impl Into<String>) -> Self {
        GetOrderRequest {
            app_id: app_id.into(),
            order_id: order_id.into(),
        }
    }
}

/// Answer of `get_order`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct GetOrderResponse {
    /// The order (always present on success).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Order>,
}

/// Reads an order by your merchant reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GetOrderByMerchantReferenceRequest {
    /// Mini app id.
    pub app_id: String,
    /// Your order reference.
    pub merchant_order_id: String,
}

impl GetOrderByMerchantReferenceRequest {
    /// A request for `merchant_order_id` of `app_id`.
    pub fn new(app_id: impl Into<String>, merchant_order_id: impl Into<String>) -> Self {
        GetOrderByMerchantReferenceRequest {
            app_id: app_id.into(),
            merchant_order_id: merchant_order_id.into(),
        }
    }
}

/// Answer of `get_order_by_merchant_reference`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct GetOrderByMerchantReferenceResponse {
    /// The order (always present on success).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Order>,
}

/// Cancels an open order. Cancellation is not a refund.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CancelOrderRequest {
    /// Mini app id.
    pub app_id: String,
    /// Order id.
    pub order_id: String,
    /// Persisted lowercase UUID identifying this cancel operation.
    pub operation_id: String,
}

/// Answer of `cancel_order`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct CancelOrderResponse {
    /// Business result.
    pub result: CancelOrderResultCode,
    /// The order; may be absent on `IdempotencyConflict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Order>,
}

/// Records a grant you already committed (with a durable receipt) after PAID.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RecordFulfillmentRequest {
    /// Mini app id.
    pub app_id: String,
    /// Order id.
    pub order_id: String,
    /// Persisted lowercase UUID identifying this fulfillment operation.
    pub operation_id: String,
    /// Your durable receipt id for the grant.
    pub receipt_id: String,
    /// Product SKU.
    pub sku: String,
    /// Product version (positive).
    #[serde(with = "i64_string")]
    pub product_version: i64,
    /// Buyer subject.
    pub buyer_sub: String,
}

/// Answer of `record_fulfillment`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct RecordFulfillmentResponse {
    /// Business result.
    pub result: RecordFulfillmentResultCode,
    /// The order; may be absent on `IdempotencyConflict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Order>,
}

/// Product snapshot priced by your backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProductSnapshot {
    /// SKU.
    pub sku: String,
    /// Version (positive).
    #[serde(with = "i64_string")]
    pub version: i64,
    /// Display name.
    pub name: String,
    /// Kind.
    pub kind: ProductKind,
}

/// Payment terms.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PaymentTerms {
    /// Positive amount in minor currency units.
    #[serde(with = "i64_string")]
    pub amount_minor: i64,
    /// Currency enabled for your Mini App.
    pub currency: String,
    /// Payment method enabled for your Mini App.
    pub method: String,
}

/// The priced offer of an order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Offer {
    /// Offer id.
    pub offer_id: String,
    /// Offer version.
    #[serde(with = "i64_string")]
    pub version: i64,
    /// Amount in minor currency units.
    #[serde(with = "i64_string")]
    pub amount_minor: i64,
    /// Currency.
    pub currency: String,
    /// Payment method.
    pub method: String,
}

/// A merchant order.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Order {
    /// Order id.
    pub order_id: String,
    /// Mini app id.
    pub app_id: String,
    /// Environment.
    pub environment: Environment,
    /// Your order reference.
    pub merchant_order_id: String,
    /// Buyer subject.
    pub buyer_sub: String,
    /// Product snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<ProductSnapshot>,
    /// Offer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer: Option<Offer>,
    /// Status (authoritative; poll it).
    pub status: OrderStatus,
    /// Fulfillment status.
    pub fulfillment_status: FulfillmentStatus,
    /// Creation time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub created_at: Option<OffsetDateTime>,
    /// Expiry time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<OffsetDateTime>,
    /// Revision.
    #[serde(with = "i64_string")]
    pub revision: i64,
    /// Payment time; `None` until paid.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub paid_at: Option<OffsetDateTime>,
}

/// Checkout created with an order.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Checkout {
    /// The order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Order>,
    /// Checkout session id for the native checkout.
    pub checkout_session_id: String,
    /// Whether the method is available (absent means `false`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub method_available: bool,
}
