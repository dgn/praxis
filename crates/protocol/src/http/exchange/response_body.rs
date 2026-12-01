// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Response body filter execution.
//!
//! Runs the pipeline's response-body filters on each chunk, buffering or
//! streaming per the pipeline's [`BodyMode`]. This runs synchronously
//! because [`HttpFilter::on_response_body`] is a plain `fn`: body filters
//! must complete without async I/O.
//!
//! [`BodyMode`]: praxis_filter::BodyMode
//! [`HttpFilter::on_response_body`]: praxis_filter::HttpFilter::on_response_body

use bytes::Bytes;
use praxis_filter::{BodyMode, FilterAction, FilterPipeline};
use tracing::{debug, error};

use super::body_util::{
    BodyFilterOutput, accumulate_stream_buffer, check_body_size_limit, exceeds_body_ceiling, release_stream_buffer,
    suppress_stream_buffer_chunk,
};
use crate::http::pingora::context::PingoraRequestCtx;

// -----------------------------------------------------------------------------
// Response Body Filters
// -----------------------------------------------------------------------------

/// Run body filters on a response body chunk; the backend-neutral core of
/// `execute`.
///
/// # Errors
///
/// Returns why the response must be aborted: a body over its limit, a
/// filter rejection or failure, or a missing request snapshot.
#[expect(clippy::too_many_lines, reason = "body filter dispatch")]
pub(crate) fn run_response_body(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> Result<(), String> {
    if ctx.connection_upgraded {
        return Ok(());
    }

    let caps = pipeline.body_capabilities();

    if !caps.needs_response_body {
        mark_delivered_at_eos(ctx, end_of_stream);
        return Ok(());
    }

    let is_stream_buffer = matches!(ctx.response_body_mode, BodyMode::StreamBuffer { .. });

    // The global body_limits ceiling applies in every mode but SizeLimit,
    // which carries its own cap. StreamBuffer's buffering cap applies only
    // while accumulating; after Release, Stream still obeys this ceiling.
    // The projection does not mutate the counter; the filter pipeline below
    // is the accumulator. `None` is only reachable with allow_unbounded_body.
    if !matches!(ctx.response_body_mode, BodyMode::SizeLimit { .. })
        && exceeds_body_ceiling(pipeline.response_body_ceiling(), ctx.response_body_bytes, body.as_ref())
    {
        return Err("response body exceeds global body limit".to_owned());
    }

    match ctx.response_body_mode {
        BodyMode::SizeLimit { max_bytes } => {
            if check_body_size_limit(body.as_ref(), &mut ctx.response_body_bytes, max_bytes) {
                return Err("response body exceeds maximum size".to_owned());
            }
            mark_delivered_at_eos(ctx, end_of_stream);
            return Ok(());
        },

        BodyMode::StreamBuffer { max_bytes } if !ctx.response_body_released => {
            if accumulate_stream_buffer(body, &mut ctx.response_body_buffer, end_of_stream, max_bytes) {
                return Err("response body exceeds stream_buffer size limit".to_owned());
            }
            if end_of_stream {
                // The mid-stream chunks were already counted incrementally,
                // and `body` now holds the frozen full buffer the pipeline
                // will count again below. Reset so the final total is the
                // buffer size, not double it.
                ctx.response_body_bytes = 0;
            }
        },

        BodyMode::Stream | BodyMode::StreamBuffer { .. } => {},
        _ => tracing::error!("unhandled BodyMode variant in response body filter"),
    }

    let (result, response_body_bytes, output) = {
        let (mut fctx, response_header) = ctx
            .response_body_context_for(pipeline)
            .ok_or_else(|| "request snapshot not set when response body hooks are active".to_owned())?;
        let r =
            pipeline.execute_http_response_body_with_response_header(&mut fctx, body, end_of_stream, response_header);
        (r, fctx.response_body_bytes, BodyFilterOutput::take_from(&mut fctx))
    };
    ctx.response_body_bytes = response_body_bytes;
    output.write_back(ctx);

    match result {
        Ok(
            FilterAction::Continue
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_),
        ) => {
            suppress_stream_buffer_chunk(body, is_stream_buffer, ctx.response_body_released, end_of_stream);
            mark_delivered_at_eos(ctx, end_of_stream);
            Ok(())
        },
        Ok(FilterAction::Release) => {
            release_stream_buffer(
                body,
                &mut ctx.response_body_mode,
                &mut ctx.response_body_released,
                &mut ctx.response_body_buffer,
                end_of_stream,
            );
            mark_delivered_at_eos(ctx, end_of_stream);
            Ok(())
        },
        Ok(FilterAction::Reject(rejection)) => {
            debug!(
                status = rejection.status,
                "response body filter rejected response; aborting connection"
            );
            Err(format!(
                "response body filter rejected response with status {}",
                rejection.status
            ))
        },
        Err(e) => {
            error!(error = %e, "filter pipeline error during response body");
            Err(format!("response body filter error: {e}"))
        },
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Record that the response was delivered to completion.
///
/// Called only on success exits: setting the flag before the size checks
/// and filter runs in the same invocation would mark responses aborted at
/// end-of-stream as delivered, suppressing the fallback access record.
fn mark_delivered_at_eos(ctx: &mut PingoraRequestCtx, end_of_stream: bool) {
    if end_of_stream {
        ctx.response_delivery_complete = true;
    }
}
