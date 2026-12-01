// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Terminal response delivery for buffered and streaming responses.
//!
//! Handles filter execution, header preparation, and downstream
//! delivery for both buffered terminal responses and streaming
//! terminal responses, including bodyless response suppression and
//! response size limit enforcement.

use bytes::Bytes;
use praxis_filter::{BodyMode, FilterAction, FilterPipeline, HttpFilterContext, Rejection, StreamingResponseBody};
use tracing::{error, warn};

use super::{
    body_util::clamp_body_mode_to_ceiling,
    headers::{RESPONSE_HOP_BY_HOP, strip_hop_by_hop_header_map, strip_reserved_internal_header_map},
};
use crate::http::pingora::context::PingoraRequestCtx;

/// Run response-header filters and persist their request-scoped state.
#[expect(clippy::too_many_lines, reason = "writeback destructuring")]
#[expect(clippy::expect_used, reason = "request_snapshot checked via let-else guard above")]
pub(crate) async fn prepare_terminal_response(
    pipeline: &FilterPipeline,
    ctx: &mut PingoraRequestCtx,
    status: u16,
    headers: http::HeaderMap,
    mut source: Option<&mut dyn StreamingResponseBody>,
) -> Result<praxis_filter::Response, Rejection> {
    let mut resp = praxis_filter::Response {
        status: http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR),
        headers,
    };
    ctx.response_phase_done = true;
    ctx.upstream_response_status = Some(status);
    let baseline_response_body_mode = ctx.response_body_mode;

    let Some(_) = ctx.request_snapshot else {
        if let Some(source) = source.as_mut() {
            source.swap_extensions(&mut ctx.extensions);
        }
        warn!("request snapshot not set for terminal response; sending as-is");
        return Ok(resp);
    };
    let (
        result,
        response_body_mode,
        cluster,
        upstream,
        extensions,
        filter_metadata,
        filter_state,
        filter_results,
        structured_metadata,
        executed_branch_filters,
        executed_indices,
        body_done,
    ) = {
        let mut fctx = ctx
            .filter_context_for(pipeline, Some(&mut resp))
            .expect("request snapshot checked above");
        let loan = TerminalExtensionLoan::new(&mut fctx, source);
        let result = pipeline.execute_http_response(loan.context).await;
        loan.keep_with_listener();
        (
            result,
            fctx.response_body_mode,
            fctx.cluster,
            fctx.upstream,
            fctx.extensions,
            fctx.filter_metadata,
            fctx.filter_state,
            fctx.filter_results,
            fctx.structured_metadata,
            fctx.executed_branch_filters,
            fctx.executed_filter_indices,
            fctx.body_done_indices,
        )
    };
    ctx.cluster = cluster;
    ctx.upstream = upstream;
    ctx.extensions = extensions;
    ctx.filter_metadata = filter_metadata;
    ctx.filter_state = filter_state;
    ctx.filter_results = filter_results;
    ctx.structured_metadata = structured_metadata;
    ctx.cached_executed_branch_filters = executed_branch_filters;
    ctx.cached_executed_filter_indices = executed_indices;
    ctx.cached_body_done_indices = body_done;
    ctx.response_body_mode =
        clamp_body_mode_to_ceiling(response_body_mode, baseline_response_body_mode, pipeline.buffer_cap());

    let outcome = match result {
        Ok(FilterAction::Reject(rejection)) => {
            warn!(status = rejection.status, "response filter rejected terminal response");
            Err(rejection)
        },
        Err(e) => {
            error!(error = %e, "response filter error on terminal response");
            Err(Rejection::status(500))
        },
        _ => Ok(resp),
    };
    #[cfg(feature = "forward-proxy")]
    let outcome = crate::http::pingora::handler::connect::refuse_unopened_tunnel(ctx, outcome);
    outcome
}

/// Lend source extensions to listener response hooks, returning them on interruption.
pub(crate) struct TerminalExtensionLoan<'borrow, 'request> {
    /// The live listener context owns the extensions during the header hooks.
    pub(crate) context: &'borrow mut HttpFilterContext<'request>,
    /// Source to recover its extensions if the header-hook future is dropped.
    pub(crate) source: Option<&'borrow mut dyn StreamingResponseBody>,
}

impl<'borrow, 'request> TerminalExtensionLoan<'borrow, 'request> {
    /// Exchange extension sets once the listener filter context is ready.
    pub(crate) fn new(
        context: &'borrow mut HttpFilterContext<'request>,
        mut source: Option<&'borrow mut dyn StreamingResponseBody>,
    ) -> Self {
        if let Some(source) = source.as_mut() {
            source.swap_extensions(&mut context.extensions);
        }
        Self { context, source }
    }

    /// Leave extensions with the listener after a normal header-hook result.
    pub(crate) fn keep_with_listener(mut self) {
        self.source = None;
    }
}

impl Drop for TerminalExtensionLoan<'_, '_> {
    fn drop(&mut self) {
        if let Some(source) = self.source.as_mut() {
            source.swap_extensions(&mut self.context.extensions);
        }
    }
}

/// Run one parent response-body filter invocation and persist its state.
#[expect(clippy::too_many_lines, reason = "writeback destructuring")]
pub(crate) fn run_parent_terminal_body_filters(
    pipeline: &FilterPipeline,
    ctx: &mut PingoraRequestCtx,
    resp: &praxis_filter::Response,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
) -> Result<(), Rejection> {
    let (
        result,
        response_body_bytes,
        cluster,
        upstream,
        extensions,
        filter_metadata,
        filter_state,
        filter_results,
        structured_metadata,
        executed_branch_filters,
        executed_indices,
        body_done,
    ) = {
        let Some(mut fctx) = ctx.filter_context_for(pipeline, None) else {
            warn!("request snapshot not set for terminal response body; sending as-is");
            return Ok(());
        };
        let r = pipeline.execute_http_response_body_with_response_header(&mut fctx, body, end_of_stream, Some(resp));
        (
            r,
            fctx.response_body_bytes,
            fctx.cluster,
            fctx.upstream,
            fctx.extensions,
            fctx.filter_metadata,
            fctx.filter_state,
            fctx.filter_results,
            fctx.structured_metadata,
            fctx.executed_branch_filters,
            fctx.executed_filter_indices,
            fctx.body_done_indices,
        )
    };
    ctx.response_body_bytes = response_body_bytes;
    ctx.cluster = cluster;
    ctx.upstream = upstream;
    ctx.extensions = extensions;
    ctx.filter_metadata = filter_metadata;
    ctx.filter_state = filter_state;
    ctx.filter_results = filter_results;
    ctx.structured_metadata = structured_metadata;
    ctx.cached_executed_branch_filters = executed_branch_filters;
    ctx.cached_executed_filter_indices = executed_indices;
    ctx.cached_body_done_indices = body_done;

    match result {
        Ok(FilterAction::Reject(rejection)) => {
            warn!(
                status = rejection.status,
                "response body filter rejected terminal response"
            );
            Err(rejection)
        },
        Err(e) => {
            error!(error = %e, "response body filter error on terminal response");
            Err(Rejection::status(500))
        },
        _ => {
            if end_of_stream {
                ctx.response_delivery_complete = true;
            }
            Ok(())
        },
    }
}

/// Remove transport framing and hop-by-hop headers before commitment.
pub(crate) fn prepare_streaming_headers(
    resp: &mut praxis_filter::Response,
    is_head: bool,
    is_not_modified: bool,
    http_version: http::Version,
) {
    strip_hop_by_hop_header_map(&mut resp.headers, RESPONSE_HOP_BY_HOP);
    strip_reserved_internal_header_map(&mut resp.headers);
    if resp.status == http::StatusCode::NO_CONTENT || (!is_head && !is_not_modified) {
        resp.headers.remove(http::header::CONTENT_LENGTH);
    }
    resp.headers.remove(http::header::TRANSFER_ENCODING);
    if http_version == http::Version::HTTP_11 && !is_head && !is_not_modified {
        resp.headers.insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
    }
}

/// Enforce an incremental response size limit after raw bytes are counted.
pub(crate) fn streaming_size_limit_exceeded(ctx: &PingoraRequestCtx, pipeline: &FilterPipeline) -> bool {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "BodyMode is non_exhaustive; every other mode has no incremental limit"
    )]
    let max_bytes = match ctx.response_body_mode {
        BodyMode::SizeLimit { max_bytes } => Some(max_bytes),
        BodyMode::Stream => pipeline.response_body_ceiling(),
        _ => None,
    };
    let Some(max_bytes) = max_bytes else {
        return false;
    };
    if ctx.response_body_bytes <= max_bytes as u64 {
        return false;
    }
    warn!(
        actual = ctx.response_body_bytes,
        limit = max_bytes,
        "streaming terminal response exceeded response body limit"
    );
    true
}
