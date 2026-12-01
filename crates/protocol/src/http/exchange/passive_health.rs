// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What a finished exchange says about the endpoint that served it.
//!
//! The adapters record the observation against the health registry; whether
//! there is one to record, and which, is decided here.

use std::sync::Arc;

use praxis_core::health::PassiveTransition;
use praxis_filter::FilterPipeline;

use super::ExchangeFault;
use crate::http::pingora::{context::PingoraRequestCtx, metrics};

// -----------------------------------------------------------------------------
// Inputs
// -----------------------------------------------------------------------------

/// Where the error that ended a request came from, as passive health and
/// the circuit breaker see it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorOrigin {
    /// The downstream client; says nothing about the endpoint.
    Downstream,

    /// The upstream, the proxy itself, or an unknown source.
    Other,
}

// -----------------------------------------------------------------------------
// Observation
// -----------------------------------------------------------------------------

/// The passive-health reading of one finished exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Observation {
    /// The exchange carries no signal about the endpoint.
    Skip,

    /// The endpoint answered acceptably.
    Success,

    /// The endpoint failed.
    Failure,
}

/// Read a finished exchange for passive health.
///
/// A request that never contacted the upstream carries no signal: a filter
/// reject or a proxy-generated terminal response after endpoint selection
/// would otherwise skew a real failure streak. Neither does a fault the
/// proxy raised, unless the upstream also answered with a failure.
///
/// A client-sourced error without an upstream response is skipped entirely:
/// a failure would eject a healthy upstream, and a success would clear a
/// real failure streak. Every other error and any 5xx count as failures; an
/// endpoint failure is not always tagged upstream, and missing one is worse
/// than an occasional false positive.
pub(crate) fn observe(
    upstream_contacted: bool,
    upstream_status: Option<u16>,
    fault: Option<ExchangeFault>,
    error: Option<ErrorOrigin>,
) -> Observation {
    let upstream_failed = upstream_status.is_some_and(|status| status >= 500);
    let local_fault = fault.is_some_and(|fault| !fault.blames_endpoint());
    if !upstream_contacted || (local_fault && !upstream_failed) || ended_by_client(error, upstream_status) {
        return Observation::Skip;
    }
    if upstream_failed || error == Some(ErrorOrigin::Other) {
        Observation::Failure
    } else {
        Observation::Success
    }
}

/// Whether the request ended on the client side before the upstream
/// answered: a downstream-sourced error with no upstream response status.
/// Such a request says nothing about the endpoint, so neither passive health
/// nor the circuit breaker may count it.
pub(crate) fn ended_by_client(error: Option<ErrorOrigin>, upstream_status: Option<u16>) -> bool {
    upstream_status.is_none() && error == Some(ErrorOrigin::Downstream)
}

// -----------------------------------------------------------------------------
// Recording
// -----------------------------------------------------------------------------

/// Record a passive health observation for the selected upstream endpoint
/// from the origin of the error that ended the request, if any.
///
/// No-op when no upstream was selected, no health registry is available,
/// or passive checking is not configured for the cluster.
pub(crate) fn record(pipeline: &FilterPipeline, error: Option<ErrorOrigin>, ctx: &PingoraRequestCtx) {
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

/// Apply passive health threshold for a single endpoint observation.
pub(crate) fn apply_passive_threshold(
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
mod tests {
    use super::{ErrorOrigin::*, Observation::*, *};

    #[test]
    fn an_exchange_is_read_by_contact_status_fault_and_error_origin() {
        let local = Some(ExchangeFault::LocalUpgrade);
        // (contacted, upstream status, fault, error origin) -> observation
        for (contacted, status, fault, error, expected) in [
            (false, Some(503), None, Some(Other), Skip),
            (true, Some(200), None, None, Success),
            (true, Some(404), None, None, Success),
            (true, Some(503), None, None, Failure),
            (true, None, None, Some(Other), Failure),
            (true, Some(200), None, Some(Other), Failure),
            (true, None, None, Some(Downstream), Skip),
            (true, Some(200), None, Some(Downstream), Success),
            (true, Some(502), None, Some(Downstream), Failure),
            (true, Some(101), local, Some(Other), Skip),
            (true, Some(503), local, Some(Other), Failure),
        ] {
            let case = format!("contacted={contacted} status={status:?} fault={fault:?} error={error:?}");
            assert_eq!(observe(contacted, status, fault, error), expected, "{case}");
        }
    }

    #[cfg(feature = "pingora")]
    #[test]
    fn an_upstream_fault_still_counts_against_the_endpoint() {
        let fault = Some(ExchangeFault::UpstreamUpgrade);
        assert_eq!(observe(true, Some(101), fault, Some(Other)), Failure);
    }
}
