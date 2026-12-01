// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The reply a client gets when the proxy itself answers: a classified
//! error's body, and the gRPC answers that stand in for one.

use http::HeaderValue;
use praxis_filter::{ErrorResponseContext, ErrorResponseFormatterHandle, FormattedErrorResponse, Rejection};

#[cfg(feature = "hyper")]
use crate::http::pingora::context::PingoraRequestCtx;

// -----------------------------------------------------------------------------
// Classified Errors
// -----------------------------------------------------------------------------

/// Classified proxy error with HTTP status and machine-readable fields.
pub(crate) struct ClassifiedError {
    /// Machine-readable error code (e.g. `upstream_connect_refused`).
    pub(crate) code: &'static str,
    /// Human-readable error message.
    pub(crate) message: &'static str,
    /// HTTP status code (e.g. 502, 504).
    pub(crate) status: u16,
}

/// Format an error with an installed formatter or the default RFC 9457 envelope.
pub(crate) fn format_error_response(
    err: &ClassifiedError,
    formatter: Option<&ErrorResponseFormatterHandle>,
) -> FormattedErrorResponse {
    if let Some(formatter) = formatter {
        let context = ErrorResponseContext::new(err.code, err.message, err.status);
        return formatter.format(&context);
    }

    FormattedErrorResponse::new(
        format!(
            r#"{{"type":"about:blank","title":"{}","status":{},"detail":"{}"}}"#,
            status_title(err.status),
            err.status,
            err.message,
        ),
        HeaderValue::from_static("application/problem+json"),
    )
}

/// Canonical HTTP reason phrase for RFC 9457 `about:blank` titles.
pub(crate) fn status_title(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Proxy Error")
}

// -----------------------------------------------------------------------------
// gRPC
// -----------------------------------------------------------------------------

/// The gRPC `DEADLINE_EXCEEDED` response for a request whose gRPC deadline
/// has passed; `None` when it has none or it has not passed. The caller
/// decides that the failure was a timeout.
#[cfg(feature = "hyper")]
pub(crate) fn deadline_exceeded_rejection(ctx: &PingoraRequestCtx) -> Option<Rejection> {
    let deadline = ctx.extensions.get::<praxis_core::grpc::GrpcDeadline>()?;
    if !deadline.is_expired() {
        return None;
    }
    Some(deadline_rejection())
}

/// Construct the response after the exact deadline has passed.
pub(crate) fn deadline_rejection() -> Rejection {
    Rejection::status(200)
        .with_header("content-type", "application/grpc")
        // An HTTP/1.1 client would otherwise read this body-less 200
        // until an EOF that keepalive never delivers.
        .with_header("content-length", "0")
        .with_header(
            "grpc-status",
            praxis_core::grpc::GrpcStatusCode::DeadlineExceeded.as_u32().to_string(),
        )
        .with_header("grpc-message", "deadline exceeded")
        .preserving_keepalive()
}

/// The text to carry as `grpc-message` for a rejection.
#[cfg(feature = "hyper")]
pub(crate) fn rejection_message(rejection: &Rejection) -> &str {
    rejection
        .body
        .as_deref()
        .and_then(|body| str::from_utf8(body).ok())
        .filter(|text| !text.is_empty())
        .unwrap_or("proxy error")
}

/// The text to carry as `grpc-message` for a rejection.
///
/// Prefers the rejection's own body when present: filters set it to name the
/// rule that fired (for example "rate limit exceeded"), giving clients a more
/// specific diagnostic than the HTTP status's canonical reason phrase.
/// Falls back through: body text → status reason phrase → "proxy error".
pub(crate) fn grpc_error_message(rejection: &Rejection) -> &str {
    rejection
        .body
        .as_deref()
        .and_then(|body| str::from_utf8(body).ok())
        .filter(|text| !text.is_empty())
        .or_else(|| {
            http::StatusCode::from_u16(rejection.status)
                .ok()
                .and_then(|status| status.canonical_reason())
        })
        .unwrap_or("proxy error")
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn problem_details_body_has_rfc9457_fields() {
        let err = ClassifiedError {
            code: "upstream_connect_refused",
            message: "Upstream connection refused",
            status: 502,
        };
        let response = format_error_response(&err, None);
        let body = String::from_utf8(response.body.to_vec()).unwrap();
        assert_eq!(
            response.content_type,
            HeaderValue::from_static("application/problem+json")
        );
        assert!(body.contains(r#""type":"about:blank""#), "body: {body}");
        assert!(body.contains(r#""title":"Bad Gateway""#), "body: {body}");
        assert!(body.contains(r#""status":502"#), "body: {body}");
        assert!(
            body.contains(r#""detail":"Upstream connection refused""#),
            "body: {body}"
        );
    }

    #[test]
    fn status_title_uses_canonical_reason_phrase() {
        assert_eq!(status_title(400), "Bad Request");
        assert_eq!(status_title(401), "Unauthorized");
        assert_eq!(status_title(403), "Forbidden");
        assert_eq!(status_title(413), "Payload Too Large");
        assert_eq!(status_title(429), "Too Many Requests");
        assert_eq!(status_title(500), "Internal Server Error");
        assert_eq!(status_title(502), "Bad Gateway");
        assert_eq!(status_title(503), "Service Unavailable");
        assert_eq!(status_title(504), "Gateway Timeout");
    }

    #[test]
    fn status_title_falls_back_for_nonstandard_codes() {
        assert_eq!(status_title(599), "Proxy Error");
    }
}
