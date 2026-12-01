// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The client and exchange spans of one upstream attempt.
//!
//! A backend opens them when it has picked an address and closes them when
//! the attempt ends, so a retry gets a fresh pair under the request span.

use tracing::Span;

use crate::http::pingora::context::PingoraRequestCtx;

/// Open spans for an attempt at the upstream `address` and `port`.
pub(crate) fn open_attempt_at(address: &str, port: u16, ctx: &mut PingoraRequestCtx) {
    close_attempt(ctx);
    if ctx.request_span.is_disabled() {
        return;
    }

    let method = ctx
        .request_snapshot
        .as_ref()
        .map_or("HTTP", |request| request.method.as_str());
    let client_span = make_client_span(&ctx.request_span, method, address, port);
    ctx.upstream_client_span = client_span.clone();
    ctx.upstream_exchange_span = make_exchange_span(&client_span, address, port);
}

/// Drop the attempt's child spans, with the exchange ending before its client.
pub(crate) fn close_attempt(ctx: &mut PingoraRequestCtx) {
    let exchange_span = std::mem::replace(&mut ctx.upstream_exchange_span, Span::none());
    exchange_span.in_scope(|| {});
    drop(exchange_span);
    let client_span = std::mem::replace(&mut ctx.upstream_client_span, Span::none());
    client_span.in_scope(|| {});
    drop(client_span);
}

/// Create the HTTP client span for one proxy attempt.
fn make_client_span(parent: &Span, method: &str, address: &str, port: u16) -> Span {
    tracing::info_span!(
        parent: parent,
        "http_client_request",
        "otel.name" = method,
        "otel.kind" = "client",
        "otel.status_code" = tracing::field::Empty,
        "http.request.method" = method,
        "http.response.status_code" = tracing::field::Empty,
        "error.type" = tracing::field::Empty,
        "server.address" = address,
        "server.port" = port,
        "upstream.connection.reused" = tracing::field::Empty,
    )
}

/// Create the internal connection/exchange span below the attempt span.
fn make_exchange_span(client_span: &Span, address: &str, port: u16) -> Span {
    tracing::info_span!(
        parent: client_span,
        "upstream_exchange",
        "otel.name" = "upstream_exchange",
        "otel.status_code" = tracing::field::Empty,
        "error.type" = tracing::field::Empty,
        "upstream.address" = address,
        "upstream.port" = port,
        "upstream.connection.reused" = tracing::field::Empty,
        "upstream.tls.version" = tracing::field::Empty,
        "http.response.status_code" = tracing::field::Empty,
        "http.response.body.size" = tracing::field::Empty,
    )
}
