// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Run the response-phase filter pipeline over a response head.

use praxis_filter::{FilterAction, FilterError, FilterPipeline};

use super::{body_util::clamp_body_mode_to_ceiling, response_head};
use crate::http::pingora::context::PingoraRequestCtx;

/// Run the response pipeline over `resp` and write its request-scoped state
/// back to `ctx`, returning the result plus whether a filter reported a
/// header change; `None` when no request snapshot exists.
#[expect(clippy::too_many_lines, reason = "writeback destructuring")]
pub(crate) async fn run_response_filters(
    pipeline: &FilterPipeline,
    ctx: &mut PingoraRequestCtx,
    resp: &mut praxis_filter::Response,
) -> Option<(Result<FilterAction, FilterError>, bool)> {
    let baseline_response_body_mode = ctx.response_body_mode;
    let (
        r,
        headers_modified,
        response_body_mode,
        cluster,
        extensions,
        filter_metadata,
        filter_state,
        executed_branch_filters,
        executed_indices,
        body_done,
        attempted_endpoints,
    ) = {
        let mut fctx = ctx.filter_context_for(pipeline, Some(resp))?;
        let r = pipeline.execute_http_response(&mut fctx).await;
        (
            r,
            fctx.response_headers_modified,
            fctx.response_body_mode,
            fctx.cluster,
            fctx.extensions,
            fctx.filter_metadata,
            fctx.filter_state,
            fctx.executed_branch_filters,
            fctx.executed_filter_indices,
            fctx.body_done_indices,
            fctx.attempted_endpoints,
        )
    };
    let headers_modified = response_head::strip_no_content_framing(resp) || headers_modified;
    ctx.cluster = cluster;
    ctx.response_body_mode =
        clamp_body_mode_to_ceiling(response_body_mode, baseline_response_body_mode, pipeline.buffer_cap());
    ctx.extensions = extensions;
    ctx.filter_metadata = filter_metadata;
    ctx.filter_state = filter_state;
    ctx.cached_executed_branch_filters = executed_branch_filters;
    ctx.cached_executed_filter_indices = executed_indices;
    ctx.cached_body_done_indices = body_done;
    ctx.attempted_endpoints = attempted_endpoints;
    Some((r, headers_modified))
}
