// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Via header injection on Pingora request and response headers; the field
//! itself is built by `exchange::via`.

use http::Version;
use tracing::debug;

use crate::http::exchange::via;

/// Append a Via entry to a Pingora request header.
pub(crate) fn append_request_via(req: &mut pingora_http::RequestHeader, upstream_version: Version) {
    let value = via::extended(&req.headers, upstream_version);
    debug!(via = ?value, "setting request Via header");
    let _insert = req.insert_header("via", value);
}

/// Append a Via entry to a Pingora response header.
///
/// Per [RFC 9110 Section 7.6.3] the `received-protocol` on a response `Via`
/// records the protocol version over which this proxy received the response,
/// i.e. the upstream leg (not the downstream client's version). Callers must
/// pass the upstream response version accordingly.
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
pub(crate) fn append_response_via(resp: &mut pingora_http::ResponseHeader, upstream_version: Version) {
    let value = via::extended(&resp.headers, upstream_version);
    debug!(via = ?value, "setting response Via header");
    let _insert = resp.insert_header("via", value);
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_headers_carry_the_extended_chain() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("via", "1.0 a").unwrap();
        req.append_header("via", "1.1 b").unwrap();
        append_request_via(&mut req, Version::HTTP_11);
        let lines: Vec<_> = req.headers.get_all("via").iter().collect();
        assert_eq!(lines, ["1.0 a, 1.1 b, 1.1 praxis"], "one combined request field-line");

        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        append_response_via(&mut resp, Version::HTTP_2);
        let lines: Vec<_> = resp.headers.get_all("via").iter().collect();
        assert_eq!(lines, ["2 praxis"], "a fresh response field-line");
    }
}
