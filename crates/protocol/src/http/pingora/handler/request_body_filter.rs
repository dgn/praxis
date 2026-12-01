// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pingora's `request_body_filter` hook over `exchange::request_body`.

use bytes::Bytes;
use praxis_filter::FilterPipeline;

use crate::http::{exchange::request_body::run_request_body, pingora::context::PingoraRequestCtx};

/// Run body filters and defer rejection delivery until the upstream is released.
pub(in crate::http) async fn execute(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<()> {
    let Err(halt) = run_request_body(pipeline, body, end_of_stream, ctx).await else {
        // Pingora treats None as upstream EOF, even before downstream EOS.
        // An empty chunk instead keeps a withheld buffered upload open.
        if !end_of_stream && body.is_none() {
            *body = Some(Bytes::new());
        }
        return Ok(());
    };
    ctx.request_body_buffer = None;
    ctx.pending_rejection = halt.rejection;
    let etype = halt.status.map_or(
        pingora_core::ErrorType::InternalError,
        pingora_core::ErrorType::HTTPStatus,
    );
    // Pingora's H2 body loop propagates downstream errors; other sources
    // are treated as upstream write failures and swallowed.
    Err(pingora_core::Error::explain(etype, halt.reason).into_down())
}
