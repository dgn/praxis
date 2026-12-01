// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Rules about a response head: whether a body follows it, and the framing
//! an HTTP/1.1 client needs once filters have had their last header edit.
//!
//! Both backends ask these questions at the response phase; neither owns the
//! answers.

use http::{Method, StatusCode, Version, header};
use praxis_filter::Response;

// -----------------------------------------------------------------------------
// Body Presence
// -----------------------------------------------------------------------------

/// Whether nothing that is an HTTP response body follows a `status` response
/// to a `method` request: a bodyless response ([RFC 9110 Section 6.4.1]) or
/// the tunnel a successful `CONNECT` opens.
///
/// [RFC 9110 Section 6.4.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-6.4.1
pub(crate) fn has_no_body(method: &Method, status: StatusCode) -> bool {
    praxis_filter::bodyless_response(status, method) || successful_connect_tunnel(method, status)
}

/// A successful CONNECT switches to tunnel bytes instead of a response body.
pub(crate) fn successful_connect_tunnel(method: &Method, status: StatusCode) -> bool {
    method == Method::CONNECT && status.is_success()
}

// -----------------------------------------------------------------------------
// Framing
// -----------------------------------------------------------------------------

/// Remove forbidden switching and 204 framing after filters have had their last header edit.
/// HEAD and 304 may retain a hypothetical representation length.
pub(crate) fn strip_no_content_framing(resp: &mut Response) -> bool {
    if !matches!(resp.status, StatusCode::SWITCHING_PROTOCOLS | StatusCode::NO_CONTENT) {
        return false;
    }
    let length = resp.headers.remove(header::CONTENT_LENGTH).is_some();
    let transfer = resp.headers.remove(header::TRANSFER_ENCODING).is_some();
    length || transfer
}

/// Use chunked framing for HTTP/1.1 event streams so Pingora flushes each
/// event instead of retaining small writes until the declared body completes.
#[cfg(feature = "pingora")]
pub(crate) fn reframe_http11_event_stream(resp: &mut Response, client_version: Option<Version>, no_body: bool) -> bool {
    let is_event_stream = resp
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"));
    if client_version != Some(Version::HTTP_11) || no_body || !is_event_stream {
        return false;
    }
    resp.headers.remove(header::CONTENT_LENGTH).is_some()
}

/// Reframe a body rewritten by a filter so an HTTP/1.1 connection can persist
/// under [RFC 9112 Section 6.3] and [RFC 9112 Section 9.3].
///
/// [RFC 9112 Section 6.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-6.3
/// [RFC 9112 Section 9.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-9.3
pub(crate) fn restore_http11_framing(resp: &mut Response, client_version: Option<Version>, no_body: bool) -> bool {
    if client_version != Some(Version::HTTP_11)
        || no_body
        || resp.headers.contains_key(header::CONTENT_LENGTH)
        || resp.headers.contains_key(header::TRANSFER_ENCODING)
    {
        return false;
    }

    let _old = resp
        .headers
        .insert(header::TRANSFER_ENCODING, http::HeaderValue::from_static("chunked"));
    true
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_presence_follows_method_and_status() {
        for (method, status, no_body) in [
            (Method::GET, StatusCode::OK, false),
            (Method::GET, StatusCode::BAD_GATEWAY, false),
            (Method::HEAD, StatusCode::OK, true),
            (Method::GET, StatusCode::EARLY_HINTS, true),
            (Method::GET, StatusCode::SWITCHING_PROTOCOLS, true),
            (Method::GET, StatusCode::NO_CONTENT, true),
            (Method::GET, StatusCode::NOT_MODIFIED, true),
            (Method::CONNECT, StatusCode::OK, true),
            (Method::CONNECT, StatusCode::BAD_GATEWAY, false),
        ] {
            assert_eq!(has_no_body(&method, status), no_body, "{method} {status}");
        }
        assert!(!successful_connect_tunnel(&Method::GET, StatusCode::OK));
    }

    #[test]
    fn framing_is_restored_only_for_an_unframed_http11_body() {
        for (version, no_body, framing, restored) in [
            (Some(Version::HTTP_11), false, None, true),
            (Some(Version::HTTP_10), false, None, false),
            (Some(Version::HTTP_2), false, None, false),
            (None, false, None, false),
            (Some(Version::HTTP_11), true, None, false),
            (
                Some(Version::HTTP_11),
                false,
                Some((header::CONTENT_LENGTH, "2")),
                false,
            ),
            (
                Some(Version::HTTP_11),
                false,
                Some((header::TRANSFER_ENCODING, "chunked")),
                false,
            ),
        ] {
            let mut resp = response(framing.clone());
            let case = format!("{version:?} no_body={no_body} framing={framing:?}");
            assert_eq!(restore_http11_framing(&mut resp, version, no_body), restored, "{case}");
            let chunked = resp
                .headers
                .get(header::TRANSFER_ENCODING)
                .is_some_and(|v| v == "chunked");
            let was_chunked = framing.is_some_and(|(name, _value)| name == header::TRANSFER_ENCODING);
            assert_eq!(chunked, restored || was_chunked, "{case}");
        }
    }

    #[cfg(feature = "pingora")]
    #[test]
    fn only_an_http11_event_stream_with_a_body_loses_its_length() {
        for (content_type, version, no_body, reframed) in [
            ("Text/Event-Stream; charset=utf-8", Some(Version::HTTP_11), false, true),
            ("text/event-stream", Some(Version::HTTP_11), true, false),
            ("text/event-stream", Some(Version::HTTP_10), false, false),
            ("text/event-stream", Some(Version::HTTP_2), false, false),
            ("text/event-stream", None, false, false),
            ("application/json", Some(Version::HTTP_11), false, false),
            ("text/event-stream-other", Some(Version::HTTP_11), false, false),
            ("text/plain; x=text/event-stream", Some(Version::HTTP_11), false, false),
        ] {
            let mut resp = response(Some((header::CONTENT_LENGTH, "16")));
            resp.headers
                .insert(header::CONTENT_TYPE, http::HeaderValue::from_static(content_type));
            let case = format!("{content_type} {version:?} no_body={no_body}");
            assert_eq!(
                reframe_http11_event_stream(&mut resp, version, no_body),
                reframed,
                "{case}"
            );
            assert_eq!(resp.headers.contains_key(header::CONTENT_LENGTH), !reframed, "{case}");
            assert_eq!(
                restore_http11_framing(&mut resp, version, no_body),
                reframed,
                "{case}: a reframed stream is chunked"
            );
        }
    }

    #[test]
    fn switching_and_no_content_lose_their_framing() {
        for (status, stripped) in [
            (StatusCode::SWITCHING_PROTOCOLS, true),
            (StatusCode::NO_CONTENT, true),
            (StatusCode::NOT_MODIFIED, false),
            (StatusCode::OK, false),
        ] {
            let mut resp = response(Some((header::CONTENT_LENGTH, "16")));
            resp.status = status;
            assert_eq!(strip_no_content_framing(&mut resp), stripped, "{status}");
            assert_eq!(resp.headers.contains_key(header::CONTENT_LENGTH), !stripped, "{status}");
        }
    }

    /// A `200` response carrying at most one framing header.
    fn response(framing: Option<(header::HeaderName, &'static str)>) -> Response {
        let mut headers = http::HeaderMap::new();
        if let Some((name, value)) = framing {
            headers.insert(name, http::HeaderValue::from_static(value));
        }
        Response {
            headers,
            status: StatusCode::OK,
        }
    }
}
