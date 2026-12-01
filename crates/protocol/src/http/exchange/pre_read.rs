// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! `StreamBuffer` pre-read logic and TRACE response construction.

use std::{collections::VecDeque, fmt::Write as _};

use praxis_filter::{
    BodyBuffer, BodyMode, FilterAction, FilterError, FilterPipeline, Rejection, Request, TrustedHeaderMutation,
};
use tracing::debug;

use crate::http::{
    body_limit::{BodyLimitPhase, body_limit_rejection},
    pingora::context::PingoraRequestCtx,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Headers allowed in TRACE echo responses.
///
/// Only headers known to be non-sensitive are echoed. All others
/// are redacted to prevent credential leakage (e.g. `Authorization`,
/// `Cookie`, `X-Auth-Token`, `X-Api-Key`).
pub(crate) const TRACE_ALLOWED_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "connection",
    "content-length",
    "content-type",
    "host",
    "max-forwards",
    "user-agent",
    "via",
];

/// Build a TRACE echo response from the request line and headers; the
/// backend-neutral core of `build_trace_response`.
pub(crate) fn trace_response_for(
    method: &http::Method,
    uri: &http::Uri,
    version: http::Version,
    headers: &http::HeaderMap,
) -> Rejection {
    let mut body = format!("{method} {uri} {version:?}\r\n");
    for (name, value) in headers {
        if !TRACE_ALLOWED_HEADERS.contains(&name.as_str()) {
            tracing::debug!(header = %name, "redacting header from TRACE response");
            continue;
        }
        let val = value.to_str().unwrap_or("[binary]");
        let _infallible = write!(body, "{name}: {val}\r\n");
    }

    let mut rejection = Rejection::status(200);
    rejection
        .headers
        .push(("Content-Type".to_owned(), "message/http".to_owned()));
    rejection.body = Some(bytes::Bytes::from(body));
    rejection
}

// -----------------------------------------------------------------------------
// StreamBuffer Pre-Read
// -----------------------------------------------------------------------------

/// Holds ordered trusted mutation log for provenance resolution.
pub(crate) struct PreReadMutations {
    /// Ordered trusted header mutation log.
    pub mutations: Vec<TrustedHeaderMutation>,
}

/// Why a pre-read pass stopped before the body ended.
pub(crate) enum PreReadStop {
    /// A filter rejected the request during body processing.
    Rejected(Rejection),

    /// A filter returned an error during body processing.
    Filter(FilterError),
}

/// One `StreamBuffer` pre-read of a request body: the chunks seen so far
/// and the filters' state across them, fed one downstream chunk at a time.
///
/// The backend-neutral core of `pre_read_body`: a backend reads the body
/// its own way, feeds each chunk (and `None` at the end) to [`feed`], and
/// stores the result with [`finish`].
///
/// [`feed`]: Self::feed
/// [`finish`]: Self::finish
pub(crate) struct PreReadPass {
    /// Accumulated body, frozen and handed to the filters at end of stream.
    pub(crate) buffer: BodyBuffer,

    /// The body the filters left at end of stream.
    pub(crate) eos_body: Option<bytes::Bytes>,

    /// Buffering cap from the pipeline's `StreamBuffer` mode.
    pub(crate) max_bytes: usize,

    /// Ordered trusted header mutations the passes emitted.
    pub(crate) mutation_log: Vec<TrustedHeaderMutation>,

    /// Downstream bytes read so far, before any filter rewrote them.
    pub(crate) original_body_bytes: u64,

    /// Whether a filter released the buffer during pre-read.
    pub(crate) released: bool,
}

impl PreReadPass {
    /// Start a pre-read when the pipeline buffers request bodies in
    /// `StreamBuffer` mode; `None` otherwise.
    pub(crate) fn new(pipeline: &FilterPipeline) -> Option<Self> {
        let BodyMode::StreamBuffer { max_bytes } = pipeline.body_capabilities().request_body_mode else {
            return None;
        };
        let max_bytes = max_bytes
            .unwrap_or_else(|| pipeline.buffer_cap())
            .min(pipeline.buffer_cap());
        Some(Self {
            buffer: BodyBuffer::new(max_bytes),
            eos_body: None,
            max_bytes,
            mutation_log: Vec::new(),
            original_body_bytes: 0,
            released: false,
        })
    }

    /// Feed the next downstream chunk, `None` at end of stream, through the
    /// request body filters. Returns `true` once the body has ended.
    ///
    /// # Errors
    ///
    /// Returns [`PreReadStop`] when the body outgrows the buffer (a 413) or
    /// a filter rejects or fails.
    #[expect(clippy::too_many_lines, reason = "buffer management orchestration")]
    pub(crate) async fn feed(
        &mut self,
        pipeline: &FilterPipeline,
        ctx: &mut PingoraRequestCtx,
        request: &Request,
        chunk: Option<bytes::Bytes>,
    ) -> Result<bool, PreReadStop> {
        let end_of_stream = chunk.is_none();
        let mut body = chunk;
        let downstream_chunk_len = u64::try_from(body.as_ref().map_or(0, bytes::Bytes::len)).unwrap_or(u64::MAX);

        // Track original downstream bytes before the synthetic EOS
        // body is created. This stays separate from the pipeline's
        // accumulate_body_bytes so the retry guard sees the original
        // size even when a ReadWrite filter shrinks or grows the body.
        self.original_body_bytes = self.original_body_bytes.saturating_add(downstream_chunk_len);

        if let Some(chunk) = &body
            && let Err(overflow) = self.buffer.push(chunk.clone())
        {
            ctx.request_body_bytes = self.original_body_bytes;
            return Err(PreReadStop::Rejected(body_limit_rejection(
                overflow.limit,
                u64::try_from(overflow.attempted).unwrap_or(u64::MAX),
                BodyLimitPhase::PreRead,
            )));
        }

        // At EOS, deliver the accumulated body to filters so
        // body writers receive the complete payload — even when
        // a read-only filter returned Release before EOS.
        if end_of_stream {
            let accumulated = std::mem::replace(&mut self.buffer, BodyBuffer::new(self.max_bytes));
            body = Some(accumulated.freeze());
        }

        ctx.request_body_bytes = if end_of_stream {
            0
        } else {
            self.original_body_bytes.saturating_sub(downstream_chunk_len)
        };

        let mut filter_ctx = ctx.build_filter_context(pipeline, request, None);
        // Seed the read-only prior log so this pass's condition evaluation
        // sees headers earlier passes promoted from the body.
        filter_ctx.prior_pre_read_mutations = std::mem::take(&mut self.mutation_log);

        let action = pipeline
            .execute_http_request_body(&mut filter_ctx, &mut body, end_of_stream)
            .await;

        // Restore the prior log (filters never write it) and append this
        // pass's mutations, before the copy-backs partially move filter_ctx.
        self.mutation_log = std::mem::take(&mut filter_ctx.prior_pre_read_mutations);
        if filter_ctx.pre_read_mutations.is_empty() {
            // Fallback for filters that only populate the legacy grouped
            // mutation queues. This preserves their existing remove -> set
            // -> add application order.
            //
            // A pre-read chain must use one mutation mechanism for forwarded
            // header provenance: either the ordered pre_read_mutations log or
            // these legacy grouped queues. Mixing them would make ordering
            // ambiguous, so the ordered log takes precedence when present.
            self.mutation_log.extend(filter_ctx.grouped_queue_mutations());
        } else {
            self.mutation_log.extend(filter_ctx.pre_read_mutations);
        }

        ctx.request_body_bytes = self.original_body_bytes;
        ctx.cluster = filter_ctx.cluster;
        ctx.rewritten_path = filter_ctx.rewritten_path;
        ctx.upstream = filter_ctx.upstream;
        ctx.attempted_endpoints = filter_ctx.attempted_endpoints;
        ctx.retry_policy = filter_ctx.retry_policy;
        ctx.route_retry_policy = filter_ctx.route_retry_policy;
        ctx.hedge_policy = filter_ctx.hedge_policy;
        ctx.cluster_admission = filter_ctx.cluster_admission;
        ctx.endpoint_reselector = filter_ctx.endpoint_reselector;
        ctx.extensions = filter_ctx.extensions;
        ctx.filter_metadata = filter_ctx.filter_metadata;
        ctx.filter_state = filter_ctx.filter_state;
        ctx.filter_results = filter_ctx.filter_results;
        ctx.cached_executed_branch_filters = filter_ctx.executed_branch_filters;
        ctx.cached_executed_filter_indices = filter_ctx.executed_filter_indices;
        ctx.cached_body_done_indices = filter_ctx.body_done_indices;
        ctx.structured_metadata = filter_ctx.structured_metadata;

        match action {
            Ok(
                FilterAction::Continue
                | FilterAction::BodyDone
                | FilterAction::TerminalResponse(_)
                | FilterAction::StreamingTerminalResponse(_),
            ) => {},
            Ok(FilterAction::Release) => {
                if !self.released {
                    debug!("StreamBuffer released during pre-read");
                    self.released = true;
                }
            },
            Ok(FilterAction::Reject(rejection)) => {
                return Err(PreReadStop::Rejected(rejection));
            },
            Err(e) => return Err(PreReadStop::Filter(e)),
        }

        if end_of_stream {
            self.eos_body = body;
        }
        Ok(end_of_stream)
    }

    /// Store the pre-read body on `ctx` for forwarding and retry replay,
    /// and return the trusted header mutations the passes emitted.
    pub(crate) fn finish(self, pipeline: &FilterPipeline, ctx: &mut PingoraRequestCtx) -> PreReadMutations {
        tracing::debug!("storing pre-read body for forwarding by request_body_filter");
        let forwarded = self.eos_body.unwrap_or_else(|| self.buffer.freeze());

        // The retry guard compares max(request_body_bytes, mutated_request_body_len)
        // against Pingora's fixed retry buffer. Keeping the original downstream
        // size here ensures a large original body still prevents retries even
        // when a ReadWrite filter shrinks the forwarded payload.
        ctx.request_body_bytes = self.original_body_bytes;
        let writer_ran = pipeline.body_capabilities().any_request_body_writer;
        let forwarded_len = forwarded.len();
        if writer_ran {
            ctx.mutated_request_body_len = Some(forwarded_len);
        }
        let chunks = if forwarded.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from([forwarded])
        };
        // A body writer may have changed the forwarded bytes (or their length). The
        // first attempt forwards them from pre_read_body; retries replay from
        // Pingora's fixed buffer (the ORIGINAL bytes). Retain the mutated body so
        // upstream_request_filter can re-seed it per retry, keeping the replayed
        // body matched to the re-stamped Content-Length.
        if writer_ran {
            ctx.retained_pre_read_body = super::body_handling::retry_copy(&chunks, forwarded_len);
        }
        ctx.pre_read_body = Some(chunks);

        ctx.request_body_released = true;

        PreReadMutations {
            mutations: self.mutation_log,
        }
    }
}
