// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase utilities for span creation, snapshotting, and validation.
//!
//! Provides helpers for OpenTelemetry span creation, request snapshot
//! population, and route template matching.


#[cfg(feature = "pingora")]
use pingora_proxy::Session;
#[cfg(feature = "pingora")]
use praxis_core::connectivity::normalize_mapped_ipv4;
#[cfg(test)]
use praxis_filter::FilterPipeline;

#[cfg(any(feature = "pingora", test))]
use super::super::super::context::PingoraRequestCtx;
#[cfg(feature = "pingora")]
use super::super::super::convert::request_header_from_session;
pub(in crate::http) use crate::http::exchange::request_utils::*;

/// Populate the request snapshot and client address for a pre-pipeline exit.
///
/// The fallback access record built during the logging phase needs a
/// request snapshot; rejections issued before the pipeline runs (Host
/// validation, header normalization, reserved-header and Max-Forwards
/// handling) would otherwise leave it unset and the record silently
/// skipped: precisely the requests operators most want logged.
#[cfg(feature = "pingora")]
pub(in crate::http) fn snapshot_for_early_exit(session: &mut Session, ctx: &mut PingoraRequestCtx) {
    if ctx.request_snapshot.is_none() {
        ctx.request_snapshot = Some(request_header_from_session(session));
    }
    if ctx.client_addr.is_none() {
        ctx.client_addr = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(std::net::SocketAddr::ip)
            .map(normalize_mapped_ipv4);
    }
}

/// Build the root tracing span for a request with `OTel` HTTP semantic
/// convention attributes.
///
/// Creates an [`info_span!`] named `"http_request"` with the
/// [OTel span name] initially set to `{method}`, upgraded to
/// `{method} {route}` when a route is matched. Span kind is `SERVER`.
/// Response-phase attributes (`http.response.status_code`,
/// `http.route`, `error.type`, `upstream.address`, `upstream.cluster`,
/// `otel.status_code`) are declared as [`Empty`] and recorded later
/// via [`record_response_span_attributes`].
///
/// [`info_span!`]: tracing::info_span
/// [OTel span name]: https://opentelemetry.io/docs/specs/semconv/http/http-spans/
/// [`Empty`]: tracing::field::Empty
/// [`record_response_span_attributes`]: super::super::span_util::record_response_span_attributes
#[cfg(feature = "pingora")]
pub(in crate::http) fn create_request_span(session: &Session, ctx: &PingoraRequestCtx) -> tracing::Span {
    let header = session.req_header();
    create_request_span_for(header.method.as_str(), header.uri.path(), &header.headers, ctx)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use praxis_filter::FilterRegistry;

    use super::*;

    fn empty_pipeline() -> FilterPipeline {
        let registry = FilterRegistry::with_builtins();
        FilterPipeline::build(&mut [], &registry).unwrap()
    }

    fn make_ctx() -> PingoraRequestCtx {
        PingoraRequestCtx::default()
    }

    #[test]
    fn record_exported_trace_id_without_an_otel_subscriber_inserts_nothing() {
        let span = tracing::info_span!("http_request");
        let mut extensions = praxis_filter::RequestExtensions::default();
        record_exported_trace_id(&span, &mut extensions);
        assert!(
            extensions.get::<praxis_filter::ExportedSpanTraceId>().is_none(),
            "without a registered OpenTelemetry layer the span context is invalid and must not be recorded"
        );
    }

    #[test]
    fn templated_route_no_templates() {
        let pipeline = empty_pipeline();
        let ctx = make_ctx();
        let input_route = Some(::metrics::SharedString::from("raw-route".to_owned()));

        let result = templated_route(&pipeline, &ctx, input_route.clone());

        assert_eq!(result, input_route, "no templates should return input unchanged");
    }

    #[test]
    fn templated_route_no_request_snapshot() {
        let pipeline = empty_pipeline();
        let ctx = make_ctx();

        let result = templated_route(&pipeline, &ctx, None);

        assert!(result.is_none(), "no snapshot should return None");
    }
}
