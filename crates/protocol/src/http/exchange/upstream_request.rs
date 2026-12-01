// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Upstream request transformations: hop-by-hop header stripping
//! and path rewriting ([RFC 9110]).
//!
//! [RFC 9110]: https://datatracker.ietf.org/doc/html/rfc9110

use http::Uri;

use super::path_traversal::has_dot_dot_traversal;
use crate::http::pingora::context::PingoraRequestCtx;

/// Parse a filter-produced path, refusing anything that is not an origin
/// form this proxy may forward; the backend-neutral core of
/// `validated_rewritten_uri`.
///
/// # Errors
///
/// Returns why the path is refused: it does not start with a single `/`,
/// does not parse, carries a scheme or authority, or has a `..` segment.
pub(crate) fn rewritten_origin_form(new_path: &str) -> Result<Uri, String> {
    if !new_path.starts_with('/') || new_path.starts_with("//") {
        return Err(format!("rewritten path must start with / but not //: {new_path}"));
    }

    let uri = new_path
        .parse::<Uri>()
        .map_err(|e| format!("invalid rewritten path: {new_path}: {e}"))?;

    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(format!("rewritten path contains scheme or authority: {new_path}"));
    }

    if has_dot_dot_traversal(uri.path()) {
        return Err(format!("rewritten path contains '..' traversal: {new_path}"));
    }

    Ok(uri)
}

// -----------------------------------------------------------------------------
// Retry Body Replay
// -----------------------------------------------------------------------------

/// Re-seed the mutated request body before a retry attempt replays it.
///
/// The first attempt forwards the post-filter body from `pre_read_body`
/// (or `adapted_request_body` when the selected-upstream phase ran), which
/// drains as it is written. A retry replays from Pingora's fixed retry buffer
/// (the ORIGINAL bytes) while `apply_mutated_content_length` re-stamps the
/// authoritative length; without re-seeding, the replayed body would not match
/// its `Content-Length` (a request-smuggling gadget). Restore the retained copy
/// so each replay matches the stamped length.
///
/// When the selected-upstream phase adapted the body (#1139), only the adapted
/// representation is replayed; the canonical body is never reseeded once
/// adaptation ran (preserves the #1138 isolation invariant). A no-op on the
/// first attempt and when no body writer ran.
pub(crate) fn reseed_retry_body(ctx: &mut PingoraRequestCtx) {
    if ctx.retained_adapted_request_body.is_some() {
        if ctx.adapted_request_body.is_none() {
            ctx.adapted_request_body = ctx.retained_adapted_request_body.clone();
        }
        return;
    }
    if ctx.pre_read_body.is_none() && ctx.retained_pre_read_body.is_some() {
        ctx.pre_read_body = ctx.retained_pre_read_body.clone();
    }
}
