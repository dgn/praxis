// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pingora's `response_body_filter` hook over `exchange::response_body`.

use std::time::Duration;

use bytes::Bytes;
use praxis_filter::FilterPipeline;

use crate::http::{exchange::response_body::run_response_body, pingora::context::PingoraRequestCtx};

/// Run body filters on a response body chunk (synchronous, like [`HttpFilter::on_response_body`]).
///
/// [`HttpFilter::on_response_body`]: praxis_filter::HttpFilter::on_response_body
pub(in crate::http) fn execute(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<Option<Duration>> {
    run_response_body(pipeline, body, end_of_stream, ctx)
        .map(|()| None)
        .map_err(|reason| pingora_core::Error::explain(pingora_core::ErrorType::InternalError, reason))
}
