//! Mini Apps merchant payments (`payments` scope).
//!
//! All five methods POST ProtoJSON to `/sdk/v1/miniapps/payments/orders...`.
//! They are retry-safe through the persisted `operation_id` in the body (no
//! `Idempotency-Key` header). Business results are returned, never turned into
//! errors or retried: inspect `result`.

mod types;

pub use types::*;

use crate::client::Client;
use crate::error::{Error, Result};
use crate::transport::RequestOpts;
use serde::de::DeserializeOwned;
use serde::Serialize;

const ORDERS_PATH: &str = "/sdk/v1/miniapps/payments/orders";
const INVALID_REQUEST: &str = "invalid payment request";
const INVALID_RESPONSE: &str = "invalid API response";

/// Payments API; obtained from [`Client::payments`].
#[derive(Debug, Clone, Copy)]
pub struct PaymentsService<'a> {
    pub(crate) client: &'a Client,
}

/// Lowercase UUID (`8-4-4-4-12` hex) that is not all zeros.
fn valid_operation(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
        && id != "00000000-0000-0000-0000-000000000000"
}

impl PaymentsService<'_> {
    /// Snapshots a backend-priced purchase. `Ok(..)` does not imply success:
    /// inspect [`CreateOrderResponse::result`]; `checkout` can be absent on a refusal.
    pub async fn create_order(&self, request: &CreateOrderRequest) -> Result<CreateOrderResponse> {
        let valid = valid_operation(&request.operation_id)
            && request.product.as_ref().is_some_and(|p| p.version > 0)
            && request.payment.as_ref().is_some_and(|p| p.amount_minor > 0);
        if !valid {
            return Err(Error::validation(INVALID_REQUEST));
        }
        let out: CreateOrderResponse = self.call("", request).await?;
        let ok_without_checkout = out.result == CreateOrderResultCode::Ok
            && !out
                .checkout
                .as_ref()
                .is_some_and(|c| c.order.is_some() && !c.checkout_session_id.is_empty());
        if out.result.is_unset() || ok_without_checkout {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        Ok(out)
    }

    /// Reads an order by id. A missing order is an HTTP 404 [`Error::Api`].
    pub async fn get_order(&self, request: &GetOrderRequest) -> Result<GetOrderResponse> {
        let out: GetOrderResponse = self.call("/get", request).await?;
        if out.order.is_none() {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        Ok(out)
    }

    /// Reads an order by your merchant reference.
    pub async fn get_order_by_merchant_reference(
        &self,
        request: &GetOrderByMerchantReferenceRequest,
    ) -> Result<GetOrderByMerchantReferenceResponse> {
        let out: GetOrderByMerchantReferenceResponse =
            self.call("/by-merchant-reference", request).await?;
        if out.order.is_none() {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        Ok(out)
    }

    /// Cancels an order (not a refund). Inspect the result, including
    /// `AlreadyPaid` and `AttemptInProgress`.
    pub async fn cancel_order(&self, request: &CancelOrderRequest) -> Result<CancelOrderResponse> {
        if !valid_operation(&request.operation_id) {
            return Err(Error::validation(INVALID_REQUEST));
        }
        let out: CancelOrderResponse = self.call("/cancel", request).await?;
        if out.result.is_unset()
            || (out.result != CancelOrderResultCode::IdempotencyConflict && out.order.is_none())
        {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        Ok(out)
    }

    /// Records a grant already committed with a durable receipt in your
    /// database after observing PAID. It does not grant the item itself.
    pub async fn record_fulfillment(
        &self,
        request: &RecordFulfillmentRequest,
    ) -> Result<RecordFulfillmentResponse> {
        if !valid_operation(&request.operation_id) || request.product_version <= 0 {
            return Err(Error::validation(INVALID_REQUEST));
        }
        let out: RecordFulfillmentResponse = self.call("/fulfillment", request).await?;
        if out.result.is_unset()
            || (out.result != RecordFulfillmentResultCode::IdempotencyConflict
                && out.order.is_none())
        {
            return Err(Error::invalid_response(INVALID_RESPONSE));
        }
        Ok(out)
    }

    async fn call<B: Serialize, T: DeserializeOwned + Default>(
        &self,
        suffix: &str,
        body: &B,
    ) -> Result<T> {
        let inner = &self.client.inner;
        let opts = RequestOpts {
            idempotency_key: None,
            retry_safe: true,
        };
        inner
            .core
            .do_json(
                &inner.payments_tokens,
                &format!("{ORDERS_PATH}{suffix}"),
                body,
                &opts,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::valid_operation;

    #[test]
    fn operation_ids() {
        assert!(valid_operation("44444444-4444-4444-8444-444444444444"));
        assert!(!valid_operation("44444444-4444-4444-8444-44444444444A"));
        assert!(!valid_operation("00000000-0000-0000-0000-000000000000"));
        assert!(!valid_operation(""));
    }
}
