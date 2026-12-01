// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Passive health checking and observation recording.
//!
//! Records health observations for selected upstream endpoints based on
//! request outcomes (connect failures, response statuses). Applies
//! configured thresholds to mark endpoints healthy or unhealthy.
//! Extracted from `mod.rs` to keep the handler module focused on
//! lifecycle hooks.

use std::sync::Arc;

use praxis_core::health::PassiveTransition;
use praxis_filter::FilterPipeline;

use super::metrics;
pub(in crate::http) use crate::http::exchange::passive_health::ErrorOrigin;
use crate::http::{
    exchange::passive_health::{Observation, observe},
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
#[cfg(feature = "pingora")]
pub(super) fn record_passive_health(
    pipeline: &FilterPipeline,
    error: Option<&pingora_core::Error>,
    ctx: &PingoraRequestCtx,
) {
    record_passive_health_outcome(pipeline, error_origin(error), ctx);
}

/// Record a passive health observation from the origin of the error that
/// ended the request, if any; the backend-neutral core of
/// `record_passive_health`.
pub(in crate::http) fn record_passive_health_outcome(
    pipeline: &FilterPipeline,
    error: Option<ErrorOrigin>,
    ctx: &PingoraRequestCtx,
) {
    let cluster_name = ctx.cluster.as_ref().or(ctx.metrics_cluster.as_ref());
    let Some(cluster_name) = cluster_name else {
        return;
    };
    let Some(idx) = ctx.selected_endpoint_index else {
        return;
    };
    let Some(registry) = pipeline.health_registry() else {
        return;
    };
    let Some(health) = registry.get(cluster_name) else {
        return;
    };

    let is_failure = match observe(ctx.upstream_contacted, ctx.upstream_response_status, ctx.fault, error) {
        Observation::Skip => return,
        Observation::Success => false,
        Observation::Failure => true,
    };
    apply_passive_threshold(health, idx, cluster_name, is_failure);
}

/// The logging hook only sees the winner. A copy that failed, or a connect
/// that never produced a status, still has to move this endpoint's passive
/// health.
#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
pub(super) fn record_hedge_attempt(
    health: &praxis_core::health::ClusterHealthEntry,
    cluster_name: &Arc<str>,
    idx: usize,
    is_failure: bool,
) {
    apply_passive_threshold(health, idx, cluster_name, is_failure);
}

/// Whether the request ended on the client side before the upstream answered:
/// a downstream-sourced error with no upstream response status. Such a
/// request says nothing about the endpoint, so neither passive health nor the
/// circuit breaker may count it.
#[cfg(feature = "pingora")]
pub(super) fn ended_by_client(error: Option<&pingora_core::Error>, upstream_status: Option<u16>) -> bool {
    crate::http::exchange::passive_health::ended_by_client(error_origin(error), upstream_status)
}

/// The origin of a Pingora error, as passive health classifies it.
#[cfg(feature = "pingora")]
fn error_origin(error: Option<&pingora_core::Error>) -> Option<ErrorOrigin> {
    error.map(|e| {
        if matches!(e.esource(), pingora_core::ErrorSource::Downstream) {
            ErrorOrigin::Downstream
        } else {
            ErrorOrigin::Other
        }
    })
}

/// Apply passive health threshold for a single endpoint observation.
fn apply_passive_threshold(
    health: &praxis_core::health::ClusterHealthEntry,
    idx: usize,
    cluster_name: &Arc<str>,
    is_failure: bool,
) {
    match health.observe_passive(idx, is_failure) {
        Some(PassiveTransition::Unhealthy { threshold }) => {
            tracing::warn!(
                cluster = %cluster_name,
                endpoint_index = idx,
                threshold,
                "passive health: endpoint marked unhealthy"
            );
            emit_passive_health_transition(health, cluster_name, metrics::HEALTH_RESULT_UNHEALTHY);
        },
        Some(PassiveTransition::Recovered { threshold }) => {
            tracing::info!(
                cluster = %cluster_name,
                endpoint_index = idx,
                threshold,
                "passive health: endpoint recovered"
            );
            emit_passive_health_transition(health, cluster_name, metrics::HEALTH_RESULT_HEALTHY);
        },
        None => {},
    }
}

/// Refresh health gauges and increment the transition counter after a passive flip.
fn emit_passive_health_transition(
    health: &praxis_core::health::ClusterHealthEntry,
    cluster_name: &Arc<str>,
    result: &'static str,
) {
    let (healthy, total) = metrics::count_healthy_endpoints(health);
    metrics::record_health_transition(
        ::metrics::SharedString::from(Arc::clone(cluster_name)),
        result,
        healthy,
        total,
    );
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "pingora")]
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
