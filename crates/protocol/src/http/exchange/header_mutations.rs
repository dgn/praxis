// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Header mutation application for pre-read and request-phase filters.
//!
//! Applies ordered header transformations (remove, set, add) to both
//! Pingora sessions and Praxis request structures, maintaining
//! consistency between the protocol and filter layers.

use std::borrow::Cow;

use praxis_filter::{Request, TrustedHeaderMutation};
use tracing::warn;

/// Apply the request pipeline's pending header mutations to a header map.
///
/// Applies generic removals and sets, then the headers filter's ordered
/// remove/set/add log, then generic extras with their replacement semantics.
/// The Pingora session follows this same order.
///
/// `extra` uses replace semantics here because that is what the session
/// receives (`insert_header`). This differs from the pre-read body phase,
/// where the same context field is drained into
/// [`TrustedHeaderMutation::Add`] and appended. The divergence is
/// deliberate: `request_id` re-emits a client-supplied ID as an extra
/// header and would duplicate it under append semantics, while pre-read
/// body filters accumulate. Do not "unify" the two without auditing both
/// sets of callers.
pub(crate) fn apply_pending_header_mutations(
    headers: &mut http::HeaderMap,
    to_remove: &[http::header::HeaderName],
    to_set: &[(http::header::HeaderName, http::header::HeaderValue)],
    ordered: &[TrustedHeaderMutation],
    extra: &[(Cow<'static, str>, String)],
) {
    for name in to_remove {
        headers.remove(name);
    }
    for (name, value) in to_set {
        let _replaced = headers.insert(name.clone(), value.clone());
    }
    apply_pre_read_mutations_to_headers(headers, ordered);
    for (name, value) in extra {
        match (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::header::HeaderValue::from_str(value),
        ) {
            (Ok(header_name), Ok(header_value)) => {
                let _replaced = headers.insert(header_name, header_value);
            },
            (name_result, value_result) => {
                warn!(
                    header = %name,
                    name_err = ?name_result.err(),
                    value_err = ?value_result.err(),
                    "skipping invalid promoted header in request snapshot"
                );
            },
        }
    }
}

/// Replay an ordered trusted mutation sequence on a header map.
pub(crate) fn apply_pre_read_mutations_to_headers(headers: &mut http::HeaderMap, mutations: &[TrustedHeaderMutation]) {
    for mutation in mutations {
        mutation.apply_to(headers);
    }
}

/// Apply pre-read mutations to the Praxis [`Request`] struct.
pub(crate) fn apply_pre_read_mutations_to_request(request: &mut Request, mutations: &[TrustedHeaderMutation]) {
    apply_pre_read_mutations_to_headers(&mut request.headers, mutations);
}
