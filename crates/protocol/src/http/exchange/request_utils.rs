// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase utilities for span creation, snapshotting, and validation.
//!
//! Provides helpers for OpenTelemetry span creation, request snapshot
//! population, and route template matching.

#[cfg(feature = "otel")]
use std::sync::Arc;

use praxis_filter::FilterPipeline;

use crate::http::{exchange::spans::http_version_label, pingora::context::PingoraRequestCtx};

/// Collapse the route label to a configured path template when one matches.
///
/// Falls back to the router's path-match pattern when no template matches,
/// so an unmatched path never widens cardinality. Returns immediately when
/// no templates are configured, which is the default.
pub(crate) fn templated_route(
    pipeline: &FilterPipeline,
    ctx: &PingoraRequestCtx,
    metrics_route: Option<::metrics::SharedString>,
) -> Option<::metrics::SharedString> {
    let templates = pipeline.route_templates();
    if templates.is_empty() {
        return metrics_route;
    }
    ctx.request_snapshot
        .as_ref()
        .and_then(|request| templates.match_path(request.uri.path()))
        .map(|label| ::metrics::SharedString::from(label.to_owned()))
        .or(metrics_route)
}

/// Build the root tracing span from the request's method, path and headers;
/// the backend-neutral core of `create_request_span`.
#[expect(
    clippy::too_many_lines,
    reason = "OTel semantic convention attributes require many span fields"
)]
pub(crate) fn create_request_span_for(
    method: &str,
    path: &str,
    headers: &http::HeaderMap,
    ctx: &PingoraRequestCtx,
) -> tracing::Span {
    let path = if path.is_empty() { "/" } else { path };
    let protocol_version = http_version_label(ctx.client_http_version.unwrap_or(http::Version::HTTP_11));
    let host = headers.get("host").and_then(|v| v.to_str().ok());
    let server_address = host.map(|h| h.split(':').next().unwrap_or(h));
    let server_port = host.and_then(|h| h.split_once(':').and_then(|(_, p)| p.parse::<u16>().ok()));
    let url_scheme = if ctx.downstream_tls { "https" } else { "http" };
    let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok());

    let span = tracing::info_span!(
        "http_request",
        "otel.name" = method,
        "otel.kind" = "server",
        "otel.status_code" = tracing::field::Empty,
        "http.request.method" = method,
        "http.route" = tracing::field::Empty,
        "url.scheme" = url_scheme,
        "url.path" = path,
        "http.response.status_code" = tracing::field::Empty,
        "error.type" = tracing::field::Empty,
        "server.address" = server_address,
        "server.port" = server_port,
        "client.address" = tracing::field::Empty,
        "upstream.address" = tracing::field::Empty,
        "network.protocol.version" = protocol_version,
        "user_agent.original" = user_agent,
        "upstream.cluster" = tracing::field::Empty,
        request_id = tracing::field::Empty,
    );

    if let Some(addr) = &ctx.client_addr {
        span.record("client.address", tracing::field::display(addr));
    }

    #[cfg(feature = "otel")]
    if let Some(parent) = praxis_core::trace_context::extract_remote_context(headers) {
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        // Set the W3C parent before this span enters the filter pipeline.
        let _set_parent = span.set_parent(parent);
    }

    span
}

/// Record the root request span's exported trace ID in the filter extensions.
///
/// No-op without the `otel` feature. With the feature, the ID is recorded only
/// when the span has a valid OpenTelemetry span context, which requires a
/// configured exporter; the tracing-opentelemetry layer returns an empty
/// context (invalid span context) otherwise. Consumers such as the policy
/// filter's request metadata fall back to the filter-level [`TraceContext`]
/// trace ID when this marker is absent.
///
/// [`TraceContext`]: praxis_filter::TraceContext
pub(crate) fn record_exported_trace_id(span: &tracing::Span, extensions: &mut praxis_filter::RequestExtensions) {
    #[cfg(feature = "otel")]
    {
        use opentelemetry::trace::TraceContextExt as _;
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        let context = span.context();
        let span_ref = context.span();
        let span_context = span_ref.span_context();
        if span_context.is_valid() {
            extensions.insert(praxis_filter::ExportedSpanTraceId(Arc::from(format!(
                "{:032x}",
                u128::from_be_bytes(span_context.trace_id().to_bytes())
            ))));
        }
    }
    #[cfg(not(feature = "otel"))]
    {
        let _ = (span, extensions);
    }
}
