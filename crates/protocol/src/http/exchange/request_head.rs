// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-head phase execution for the standard Pingora path.
//!
//! Runs the opted-in `on_request_head` hooks once, after ingress
//! normalization and reserved-header validation but before any optional
//! `StreamBuffer` request-body pre-read and before the main request phase.
//! Facts a head filter publishes (extensions, metadata, filter results,
//! filter state) are written back to
//! [`PingoraRequestCtx`](crate::http::pingora::context::PingoraRequestCtx) so the pre-read
//! pass and the request phase observe them; trusted header mutations are
//! applied physically to the session and request, where they are trusted by
//! construction because reserved-header validation already ran.

use praxis_filter::{FilterAction, FilterError, FilterPipeline, Request, TrustedHeaderMutation};

use crate::http::pingora::context::PingoraRequestCtx;

/// Run every opted-in filter's `on_request_head` against `request`, write
/// the published facts back to `ctx`, and return the head action with the
/// trusted header mutations the caller applies on a continue; the
/// backend-neutral core of `run`.
///
/// # Errors
///
/// Returns [`FilterError`] when a head filter fails with a closed
/// `failure_mode`.
pub(crate) async fn run_head_filters(
    pipeline: &FilterPipeline,
    request: &Request,
    ctx: &mut PingoraRequestCtx,
) -> Result<(FilterAction, Vec<TrustedHeaderMutation>), FilterError> {
    let (action, mutations) = {
        let mut filter_ctx = ctx.build_filter_context(pipeline, request, None);
        let action = pipeline.execute_http_request_head(&mut filter_ctx).await;

        // Capture trusted header mutations with the same precedence as the
        // pre-read pass: the ordered log wins, else the grouped queues.
        let mutations = filter_ctx.take_pass_header_mutations();

        // Publish head facts back to ctx before propagating any error.
        // `build_filter_context` moved these out of ctx (including the
        // per-request prepared extensions), so the write-back is required for
        // pre-read and the request phase to see them, not merely to forward
        // head-set values. A closed-failure error must not skip it: pre_read_body
        // and run_pipeline likewise restore facts before returning `Err`, so the
        // 500's fallback access record still observes head-published facts.
        ctx.extensions = filter_ctx.extensions;
        ctx.filter_metadata = filter_ctx.filter_metadata;
        ctx.filter_state = filter_ctx.filter_state;
        ctx.filter_results = filter_ctx.filter_results;
        ctx.structured_metadata = filter_ctx.structured_metadata;

        (action?, mutations)
    };

    Ok((action, mutations))
}
