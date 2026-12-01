// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pingora's side of the retry engine: classify a Pingora error and mark
//! it with the decision `exchange::retry` reached.

use crate::http::{
    exchange::retry::{RetryOutcome, connect_failure_retry, response_status_retry},
    pingora::context::PingoraRequestCtx,
};

/// Handle upstream connect failures with the policy-aware retry engine.
///
/// Retries are skipped when the effective forwarded body size exceeds
/// the configured replay limit, the method is non-idempotent without
/// opt-in, the budget is exhausted, or the overall deadline has passed.
pub(super) fn handle_connect_failure(
    ctx: &mut PingoraRequestCtx,
    e: Box<pingora_core::Error>,
) -> Box<pingora_core::Error> {
    let outcome = classify_error(&e);
    let retry = connect_failure_retry(ctx, outcome);
    let mut e = e;
    e.set_retry(retry);
    e
}

/// Decide whether an HTTP response status should trigger a retry.
///
/// Returns `Some(error)` marked retriable when the status is retriable
/// and all guards pass; `None` when the response should be forwarded.
pub(super) fn maybe_retry_response(ctx: &mut PingoraRequestCtx, status: u16) -> Option<Box<pingora_core::Error>> {
    if !response_status_retry(ctx, status) {
        return None;
    }
    let mut e = pingora_core::Error::explain(pingora_core::ErrorType::HTTPStatus(status), "retriable upstream status");
    e.set_retry(true);
    Some(e)
}

/// Classify a Pingora error into a [`RetryOutcome`].
#[must_use]
fn classify_error(e: &pingora_core::Error) -> RetryOutcome {
    use pingora_core::ErrorType;
    match e.etype() {
        ErrorType::ConnectError
        | ErrorType::ConnectTimedout
        | ErrorType::ConnectRefused
        | ErrorType::ConnectNoRoute
        | ErrorType::ConnectProxyFailure
        | ErrorType::TLSHandshakeFailure
        | ErrorType::TLSHandshakeTimedout => RetryOutcome::ConnectFailure,
        ErrorType::ConnectionClosed => RetryOutcome::Reset,
        ErrorType::H2Error => classify_h2_error(e),
        ErrorType::H2Downgrade | ErrorType::InvalidH2 => RetryOutcome::RefusedStream,
        ErrorType::HTTPStatus(code) => RetryOutcome::StatusCode(*code),
        ErrorType::ReadError | ErrorType::ReadTimedout | ErrorType::WriteError | ErrorType::WriteTimedout => {
            RetryOutcome::Reset
        },
        _ => RetryOutcome::Other,
    }
}

/// Classify an `H2Error` by the underlying [`h2::Error`].
///
/// Only a `REFUSED_STREAM` reset guarantees the upstream did not process the
/// request ([RFC 9113 Section 8.7]), so only that maps to
/// [`RetryOutcome::RefusedStream`]. A GOAWAY or I/O failure is treated like a
/// connection reset, and any other stream or connection error (for example
/// `INTERNAL_ERROR` after the backend acted) is never retriable.
///
/// [`h2::Error`]: h2::Error
/// [RFC 9113 Section 8.7]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.7
fn classify_h2_error(e: &pingora_core::Error) -> RetryOutcome {
    let Some(h2_error) = e.root_cause().downcast_ref::<h2::Error>() else {
        return RetryOutcome::Other;
    };
    if h2_error.reason() == Some(h2::Reason::REFUSED_STREAM) {
        RetryOutcome::RefusedStream
    } else if h2_error.is_go_away() || h2_error.is_io() {
        RetryOutcome::Reset
    } else {
        RetryOutcome::Other
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn h2_error_with_reason(reason: h2::Reason) -> pingora_core::BError {
        pingora_core::Error::because(
            pingora_core::ErrorType::H2Error,
            "while reading h2 header",
            h2::Error::from(reason),
        )
    }

    #[test]
    fn h2_refused_stream_is_refused_stream() {
        assert_eq!(
            classify_error(&h2_error_with_reason(h2::Reason::REFUSED_STREAM)),
            RetryOutcome::RefusedStream,
            "REFUSED_STREAM guarantees no processing and must classify as refused stream"
        );
    }

    #[test]
    fn h2_internal_error_is_not_refused_stream() {
        assert_eq!(
            classify_error(&h2_error_with_reason(h2::Reason::INTERNAL_ERROR)),
            RetryOutcome::Other,
            "a generic H2 stream error may follow processing and must not be retriable"
        );
    }

    #[test]
    fn h2_error_without_cause_is_other() {
        assert_eq!(
            classify_error(&pingora_core::Error::new(pingora_core::ErrorType::H2Error)),
            RetryOutcome::Other,
            "an H2 error with no h2 cause must not be assumed refused"
        );
    }
}
