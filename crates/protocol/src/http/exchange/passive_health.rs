// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What a finished exchange says about the endpoint that served it.
//!
//! The adapters record the observation against the health registry; whether
//! there is one to record, and which, is decided here.

use super::ExchangeFault;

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
