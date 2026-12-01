// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase pipeline orchestration.
//!
//! Houses the request-phase entry point (`execute`) and the pipeline
//! runner (`run_pipeline`). Validation, pre-read, header mutation, body
//! handling, request utilities, and terminal response delivery are
//! delegated to the sibling theme modules.

use std::{borrow::Cow, sync::Arc};

use bytes::Bytes;
use praxis_filter::{FilterAction, FilterError, FilterPipeline, Request, TrustedHeaderMutation};

use super::{
    body_handling::{selected_upstream_body_limit, store_adapted_request_body, store_canonical_request_body},
    body_util::clamp_body_mode_to_ceiling,
    header_mutations::apply_pending_header_mutations,
    request_utils::templated_route,
};
use crate::http::{
    body_limit::{BodyLimitPhase, body_limit_rejection},
    pingora::context::PingoraRequestCtx,
};

// -----------------------------------------------------------------------------
// PipelineResult
// -----------------------------------------------------------------------------

/// Results from running the request-phase filter pipeline.
///
/// The header lists were already applied to the request snapshot; the
/// Pingora handler applies them to its session's forwarded head as well.
#[cfg_attr(
    not(feature = "pingora"),
    expect(
        dead_code,
        reason = "the hyper backend forwards the snapshot the lists were applied to"
    )
)]
pub(crate) struct PipelineResult {
    /// Final filter action.
    pub(crate) action: FilterAction,

    /// Extra headers to add to the upstream request.
    pub(crate) extra_headers: Vec<(Cow<'static, str>, String)>,

    /// Headers to remove from the upstream request.
    pub(crate) headers_to_remove: Vec<http::header::HeaderName>,

    /// Headers to set (overwrite) on the upstream request.
    pub(crate) headers_to_set: Vec<(http::header::HeaderName, http::header::HeaderValue)>,

    /// Ordered headers-filter mutations applied after generic remove/set.
    pub(crate) header_mutations: Vec<TrustedHeaderMutation>,
}

// -----------------------------------------------------------------------------
// AdaptedRequestBody
// -----------------------------------------------------------------------------

/// Adapted selected-upstream request body captured for storage after a
/// successful adaptation with a body writer (#1139).
///
/// `Some(_)` signals the Continue writeback to store the adapted representation;
/// the inner `Option<Bytes>` is the frozen adapted body (`None`/empty = empty
/// body forwarded under `Content-Length: 0`).
pub(crate) struct AdaptedRequestBody(Option<Bytes>);

/// Canonical request body after the once-per-request bound-upstream phase.
///
/// Kept distinct from [`AdaptedRequestBody`]: this representation is replayed
/// for direct dispatch and is also the input to exchange-local selected-upstream
/// adaptation.
pub(crate) struct CanonicalRequestBody(Bytes);

// -----------------------------------------------------------------------------
// Request-Phase Pipeline
// -----------------------------------------------------------------------------

/// Run the request-phase filter pipeline and snapshot the request for later phases.
///
/// Returns the final action and any extra headers promoted by filters.
#[expect(clippy::too_many_lines, reason = "writeback destructuring")]
pub(crate) async fn run_pipeline(
    pipeline: &FilterPipeline,
    mut request: Request,
    ctx: &mut PingoraRequestCtx,
) -> Result<PipelineResult, FilterError> {
    let baseline_request_body_mode = ctx.request_body_mode;
    let baseline_response_body_mode = ctx.response_body_mode;
    let (
        action,
        extra_headers,
        headers_to_remove,
        headers_to_set,
        header_mutations,
        cluster,
        upstream,
        rewritten_path,
        request_body_mode,
        response_body_mode,
        selected_endpoint_index,
        metrics_route,
        attempted_endpoints,
        retry_policy,
        route_retry_policy,
        hedge_policy,
        cluster_admission,
        endpoint_reselector,
        extensions,
        filter_metadata,
        filter_state,
        executed_branch_filters,
        executed_indices,
        body_done,
        // Pre-read mutations were consumed by endpoint_selector during
        // on_request. Cleared below to prevent stale provenance reuse.
        _pre_read_mutations,
        structured_metadata,
        canonical_body,
        adapted_body,
    ) = {
        let selected_upstream_participates = pipeline.body_capabilities().needs_selected_upstream_request_body;
        // Canonical pre-read body for the selected-upstream phase. Read before
        // building the filter context, which borrows nothing from `ctx`.
        let pre_read_body = if selected_upstream_participates {
            ctx.pre_read_body.as_ref().and_then(|chunks| {
                // `StreamBuffer` accumulation freezes the whole pre-read body into
                // a single chunk (mirrored by `store_adapted_request_body`), so the
                // phase only ever consumes the front chunk. Assert the invariant so
                // a future multi-chunk representation cannot silently truncate the
                // body handed to the selected-upstream phase.
                debug_assert!(
                    chunks.len() <= 1,
                    "pre_read_body should be a single frozen chunk, found {}",
                    chunks.len()
                );
                chunks.front().cloned()
            })
        } else {
            None
        };

        let mut filter_ctx = ctx.build_filter_context(pipeline, &request, None);

        let mut action = pipeline.execute_http_request(&mut filter_ctx).await;
        let canonical_body = filter_ctx.take_bound_request_body_rewrite().map(CanonicalRequestBody);
        // A bound rewrite is the body this request forwards, so adaptation
        // starts from it; an emptied rewrite reads as no body, like an empty
        // pre-read.
        let mut working_body = match &canonical_body {
            Some(CanonicalRequestBody(rewritten)) if selected_upstream_participates => {
                Some(rewritten.clone()).filter(|body| !body.is_empty())
            },
            _ => pre_read_body,
        };

        // #1139: selected-upstream request-body phase. Runs on the SAME live
        // filter_ctx after upstream selection, before the fields are extracted.
        // Gated on a successful request action plus a selected upstream, so it
        // runs for every successful selection (pinned/affinity, panic, normal)
        // and never before an upstream exists.
        //
        // The `Continue | Release | BodyDone` set mirrors the proceed-action
        // family matched at the outer writeback (see the `match action` below)
        // and in `execute`. In practice `execute_http_request` collapses a
        // filter's `Release`/`BodyDone` into `Continue` (run_request_filter,
        // crates/filter/src/pipeline/http_utils.rs), so only `Continue` is
        // reachable here; the full set keeps the three gates in lockstep.
        let mut adapted_body: Option<AdaptedRequestBody> = None;
        if selected_upstream_participates
            && matches!(
                &action,
                Ok(FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone)
            )
            && filter_ctx.upstream.is_some()
        {
            match pipeline
                .execute_http_selected_upstream_request_body(&mut filter_ctx, &mut working_body)
                .await
            {
                Ok(FilterAction::Reject(rejection)) => {
                    action = Ok(FilterAction::Reject(rejection));
                },
                Ok(_) => {
                    if pipeline.body_capabilities().any_selected_upstream_request_body_writer {
                        let adapted_len = working_body.as_ref().map_or(0, Bytes::len);
                        let limit = selected_upstream_body_limit(pipeline);
                        if adapted_len > limit {
                            action = Ok(FilterAction::Reject(body_limit_rejection(
                                limit,
                                u64::try_from(adapted_len).unwrap_or(u64::MAX),
                                BodyLimitPhase::SelectedUpstream,
                            )));
                        } else {
                            adapted_body = Some(AdaptedRequestBody(working_body));
                        }
                    }
                },
                Err(e) => {
                    action = Err(e);
                },
            }
        }

        (
            action,
            filter_ctx.extra_request_headers,
            filter_ctx.request_headers_to_remove,
            filter_ctx.request_headers_to_set,
            filter_ctx.request_header_mutations,
            filter_ctx.cluster,
            filter_ctx.upstream,
            filter_ctx.rewritten_path,
            filter_ctx.request_body_mode,
            filter_ctx.response_body_mode,
            filter_ctx.selected_endpoint_index,
            filter_ctx.metrics_route,
            filter_ctx.attempted_endpoints,
            filter_ctx.retry_policy,
            filter_ctx.route_retry_policy,
            filter_ctx.hedge_policy,
            filter_ctx.cluster_admission,
            filter_ctx.endpoint_reselector,
            filter_ctx.extensions,
            filter_ctx.filter_metadata,
            filter_ctx.filter_state,
            filter_ctx.executed_branch_filters,
            filter_ctx.executed_filter_indices,
            filter_ctx.body_done_indices,
            filter_ctx.pre_read_mutations,
            filter_ctx.structured_metadata,
            canonical_body,
            adapted_body,
        )
    };

    // Mirror every pending header mutation into request_snapshot so that
    // later phases (body, response) read the same headers the upstream
    // will receive. The same remove -> set -> add order is applied to the
    // Pingora session by the caller; the two must not diverge, or a
    // response-phase filter reads a request that was never sent.
    apply_pending_header_mutations(
        &mut request.headers,
        &headers_to_remove,
        &headers_to_set,
        &header_mutations,
        &extra_headers,
    );
    ctx.request_snapshot = Some(request);
    ctx.extensions = extensions;
    ctx.filter_metadata = filter_metadata;
    ctx.filter_state = filter_state;
    ctx.cached_executed_branch_filters = executed_branch_filters;
    ctx.cached_executed_filter_indices = executed_indices;
    ctx.cached_body_done_indices = body_done;

    // Pre-read mutations were consumed by the request pipeline (e.g.
    // endpoint_selector). Clear them so later phases cannot reuse stale
    // routing authority from a previous request phase.
    ctx.pre_read_mutations = Vec::new();
    ctx.structured_metadata = structured_metadata;
    ctx.metrics_cluster_shared = cluster.as_ref().map(|c| ::metrics::SharedString::from(Arc::clone(c)));
    ctx.metrics_cluster.clone_from(&cluster);

    // Templating runs here, at the single point where the route label is
    // set, so the OTel `http.route` attribute read from the same field
    // later cannot disagree with the metric.
    ctx.metrics_route = templated_route(pipeline, ctx, metrics_route);
    ctx.response_body_mode =
        clamp_body_mode_to_ceiling(response_body_mode, baseline_response_body_mode, pipeline.buffer_cap());

    // Write back the request-scoped upstream and retry lifecycle on EVERY
    // outcome, not just Continue. A filter ordered after the load_balancer
    // that returns Reject/TerminalResponse still took the cluster retry
    // lease and the strategy in-flight slot in on_request; the response
    // phase (always run via the logging hook) can only release them if the
    // cluster, upstream, endpoint index and retry state are visible on ctx.
    ctx.cluster = cluster;
    ctx.upstream = upstream;
    ctx.selected_endpoint_index = selected_endpoint_index;
    ctx.cluster_admission = cluster_admission;
    ctx.endpoint_reselector = endpoint_reselector;

    match action {
        Ok(FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone) => {
            ctx.rewritten_path = rewritten_path;
            ctx.request_body_mode =
                clamp_body_mode_to_ceiling(request_body_mode, baseline_request_body_mode, pipeline.buffer_cap());
            ctx.attempted_endpoints = attempted_endpoints;
            ctx.retry_policy = retry_policy;
            ctx.route_retry_policy = route_retry_policy;
            ctx.hedge_policy = hedge_policy;
            if let Some(CanonicalRequestBody(body)) = canonical_body {
                store_canonical_request_body(ctx, body);
            }
            if let Some(AdaptedRequestBody(body)) = adapted_body {
                store_adapted_request_body(ctx, body);
            }
            Ok(PipelineResult {
                action: FilterAction::Continue,
                extra_headers,
                headers_to_remove,
                headers_to_set,
                header_mutations,
            })
        },
        Ok(FilterAction::Reject(rejection)) => Ok(PipelineResult {
            action: FilterAction::Reject(rejection),
            extra_headers: Vec::new(),
            headers_to_remove: Vec::new(),
            headers_to_set: Vec::new(),
            header_mutations: Vec::new(),
        }),
        Ok(FilterAction::TerminalResponse(terminal)) => Ok(PipelineResult {
            action: FilterAction::TerminalResponse(terminal),
            extra_headers: Vec::new(),
            headers_to_remove: Vec::new(),
            headers_to_set: Vec::new(),
            header_mutations: Vec::new(),
        }),
        Ok(FilterAction::StreamingTerminalResponse(terminal)) => Ok(PipelineResult {
            action: FilterAction::StreamingTerminalResponse(terminal),
            extra_headers: Vec::new(),
            headers_to_remove: Vec::new(),
            headers_to_set: Vec::new(),
            header_mutations: Vec::new(),
        }),
        Err(e) => Err(e),
    }
}
