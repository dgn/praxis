// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Max-Forwards handling per [RFC 9110 Section 7.6.2].
//!
//! [RFC 9110]: https://datatracker.ietf.org/doc/html/rfc9110
//! [RFC 9110 Section 7.6.2]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.2

/// Parse `Max-Forwards` from request headers; the backend-neutral core of
/// `parse_max_forwards`.
pub(crate) fn parse_max_forwards_header(headers: &http::HeaderMap) -> Option<u32> {
    headers
        .get("max-forwards")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
}
