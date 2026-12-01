// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Passive health for a Pingora error; `exchange::passive_health` reads and records it.
//!
//! Records health observations for selected upstream endpoints based on
//! request outcomes (connect failures, response statuses). Applies
//! configured thresholds to mark endpoints healthy or unhealthy.
//! Extracted from `mod.rs` to keep the handler module focused on
//! lifecycle hooks.

use praxis_filter::FilterPipeline;

use crate::http::{
    exchange::passive_health::{ErrorOrigin, record},
    pingora::context::PingoraRequestCtx,
};

/// Record a passive health observation for the selected upstream endpoint.
///
/// Called from the `logging` hook on every completed request. Determines
/// success/failure from the error argument and the stashed upstream
/// response status code.
///
/// No-op when no upstream was selected, no health registry is available,
/// or passive checking is not configured for the cluster.
pub(super) fn record_passive_health(
    pipeline: &FilterPipeline,
    error: Option<&pingora_core::Error>,
    ctx: &PingoraRequestCtx,
) {
    record(pipeline, error_origin(error), ctx);
}

/// The logging hook only sees the winner. A copy that failed, or a connect
/// that never produced a status, still has to move this endpoint's passive
/// health.
#[cfg(feature = "hedged-requests")]
pub(super) fn record_hedge_attempt(
    health: &praxis_core::health::ClusterHealthEntry,
    cluster_name: &std::sync::Arc<str>,
    idx: usize,
    is_failure: bool,
) {
    crate::http::exchange::passive_health::apply_passive_threshold(health, idx, cluster_name, is_failure);
}

/// Whether the request ended on the client side before the upstream answered:
/// a downstream-sourced error with no upstream response status. Such a
/// request says nothing about the endpoint, so neither passive health nor the
/// circuit breaker may count it.
pub(super) fn ended_by_client(error: Option<&pingora_core::Error>, upstream_status: Option<u16>) -> bool {
    crate::http::exchange::passive_health::ended_by_client(error_origin(error), upstream_status)
}

/// The origin of a Pingora error, as passive health classifies it.
fn error_origin(error: Option<&pingora_core::Error>) -> Option<ErrorOrigin> {
    error.map(|e| {
        if matches!(e.esource(), pingora_core::ErrorSource::Downstream) {
            ErrorOrigin::Downstream
        } else {
            ErrorOrigin::Other
        }
    })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use pingora_core::{Error, ErrorType};

    use super::ended_by_client;

    #[test]
    fn a_client_abort_before_any_upstream_response_ended_by_client() {
        let error = Error::new_down(ErrorType::ConnectionClosed);
        assert!(
            ended_by_client(Some(&error), None),
            "a downstream error with no upstream status must not be charged to the endpoint"
        );
    }

    #[test]
    fn upstream_errors_and_answered_requests_are_not_client_endings() {
        let upstream = Error::new_up(ErrorType::ConnectionClosed);
        let downstream = Error::new_down(ErrorType::ConnectionClosed);
        assert!(
            !ended_by_client(Some(&upstream), None),
            "an upstream error is the endpoint's"
        );
        assert!(
            !ended_by_client(Some(&downstream), Some(502)),
            "once the upstream answered, its status is the signal"
        );
        assert!(!ended_by_client(None, None), "no error is not a client ending");
    }
}
