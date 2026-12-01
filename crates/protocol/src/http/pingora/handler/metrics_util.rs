// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request metrics for a Pingora session; `exchange::request_metrics` emits them.

use pingora_proxy::Session;

use crate::http::{exchange::request_metrics::emit_request_metrics_for, pingora::context::PingoraRequestCtx};

/// Emit Prometheus metrics for a completed HTTP request.
///
/// No-op when the Prometheus recorder has not been installed.
pub(super) fn emit_request_metrics(session: &Session, ctx: &PingoraRequestCtx) {
    let status_code = session.response_written().map_or(0, |resp| resp.status.as_u16());
    emit_request_metrics_for(status_code, session.req_header().method.as_str(), ctx);
}
