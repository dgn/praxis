// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Why an exchange that reached an upstream did not end as that upstream's
//! answer, and what each consumer of that fact does about it.
//!
//! Retry, passive health and the attempt spans ask the fault instead of
//! comparing variants, so a new fault is one variant here: the exhaustive
//! matches below make it state its policy, and no consumer changes.

// -----------------------------------------------------------------------------
// ExchangeFault
// -----------------------------------------------------------------------------

/// A final failure of an exchange, recorded once on the request context.
///
/// Independent of the first error recorded for metrics: the metric names a
/// root cause, this names who is responsible for the outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExchangeFault {
    /// The upstream answered a protocol switch with an invalid response.
    #[cfg(feature = "pingora")]
    UpstreamUpgrade,

    /// Local policy or a filter refused the protocol switch of an otherwise
    /// ordinary exchange.
    LocalUpgrade,
}

impl ExchangeFault {
    /// Whether the selected endpoint is responsible for the fault.
    ///
    /// A fault the proxy raised says nothing about the endpoint: passive
    /// health skips it unless the upstream also answered with a failure, and
    /// the attempt spans stay unmarked.
    pub(crate) const fn blames_endpoint(self) -> bool {
        match self {
            #[cfg(feature = "pingora")]
            Self::UpstreamUpgrade => true,
            Self::LocalUpgrade => false,
        }
    }

    /// Whether the fault ends the request without another upstream attempt.
    #[cfg(feature = "pingora")]
    pub(crate) const fn forbids_retry(self) -> bool {
        match self {
            // Pingora may already have switched the downstream to opaque
            // tunnel mode after a 101, so no upgrade fault can be replayed.
            Self::UpstreamUpgrade | Self::LocalUpgrade => true,
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::ExchangeFault;

    #[test]
    fn each_fault_states_its_policy() {
        // (fault, blames the endpoint)
        let cases = [
            #[cfg(feature = "pingora")]
            (ExchangeFault::UpstreamUpgrade, true),
            (ExchangeFault::LocalUpgrade, false),
        ];
        for (fault, blames_endpoint) in cases {
            assert_eq!(fault.blames_endpoint(), blames_endpoint, "{fault:?}: endpoint blame");
            #[cfg(feature = "pingora")]
            assert!(fault.forbids_retry(), "{fault:?}: an upgrade fault is never retried");
        }
    }
}
