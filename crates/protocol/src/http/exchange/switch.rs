// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Admission of a `101 Switching Protocols` response: once as the upstream
//! sent it, and again after response filters have had their last edit.
//!
//! The adapter supplies the response head and carries out the refusal; every
//! rule about which switch may reach the client is decided here.

use http::{HeaderMap, StatusCode, Version};
use praxis_filter::{FilterPipeline, RequestExtensions, Response};
use tracing::{error, warn};

use super::ExchangeFault;
use crate::http::upgrade::{self, WebSocketOffer};

/// Negotiation headers a response filter must leave as the upstream sent them.
const NEGOTIATION_HEADERS: [&str; 3] = [
    "sec-websocket-accept",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
];

// -----------------------------------------------------------------------------
// SwitchRefusal
// -----------------------------------------------------------------------------

/// A protocol switch that must not reach the client; answered as a 502.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SwitchRefusal {
    /// Who is responsible for the refusal.
    pub(crate) fault: ExchangeFault,
    /// Bounded metric classification.
    pub(crate) code: &'static str,
    /// Stable explanation for the proxy error.
    pub(crate) reason: &'static str,
}

/// A refusal the upstream's own response caused.
const fn upstream(code: &'static str, reason: &'static str) -> SwitchRefusal {
    SwitchRefusal {
        fault: ExchangeFault::UpstreamUpgrade,
        code,
        reason,
    }
}

/// A refusal local policy or a response filter caused.
const fn local(code: &'static str, reason: &'static str) -> SwitchRefusal {
    SwitchRefusal {
        fault: ExchangeFault::LocalUpgrade,
        code,
        reason,
    }
}

// -----------------------------------------------------------------------------
// Admission
// -----------------------------------------------------------------------------

/// Admit the upstream's response head, returning whether it is a valid
/// switch answering the `offer` this request was admitted with.
pub(crate) fn admit_upstream(
    status: StatusCode,
    version: Version,
    headers: &HeaderMap,
    offer: Option<&WebSocketOffer>,
) -> Result<bool, SwitchRefusal> {
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return Ok(false);
    }
    let Some(offer) = offer else {
        error!("upstream sent unsolicited 101 without matching request Upgrade header");
        return Err(upstream(
            "upgrade_unsolicited_101",
            "unsolicited 101 response from upstream",
        ));
    };
    if version != Version::HTTP_11 {
        return Err(upstream(
            "upgrade_response_invalid",
            "WebSocket switching requires HTTP/1.1",
        ));
    }
    upgrade::validate_response(offer, headers).map_err(|reason| upstream("upgrade_response_invalid", reason))?;
    Ok(true)
}

/// Admit the response head response filters produced, given whether the
/// upstream's own head was an admitted switch.
///
/// The upstream request hook verified the transmitted offer. The response
/// hooks can change only the response, whose negotiation must still match.
pub(crate) fn admit_filtered(
    upstream_switched: bool,
    upstream_headers: &HeaderMap,
    resp: &Response,
    extensions: &RequestExtensions,
    listener: &str,
) -> Result<(), SwitchRefusal> {
    if resp.status != StatusCode::SWITCHING_PROTOCOLS {
        return if upstream_switched {
            Err(local(
                "upgrade_response_status_modified",
                "a response filter changed the WebSocket switching status",
            ))
        } else {
            Ok(())
        };
    }
    if !upstream_switched {
        return Err(local(
            "upgrade_synthesized_101",
            "101 response was not accepted from the upstream",
        ));
    }
    admit_kept_switch(upstream_headers, resp, extensions, listener)
}

/// Admit a filtered `101` that answers the upstream's own admitted switch.
fn admit_kept_switch(
    upstream_headers: &HeaderMap,
    resp: &Response,
    extensions: &RequestExtensions,
    listener: &str,
) -> Result<(), SwitchRefusal> {
    if NEGOTIATION_HEADERS
        .iter()
        .any(|name| upstream_headers.get_all(*name) != resp.headers.get_all(*name))
    {
        return Err(local(
            "upgrade_response_invalid",
            "a response filter changed WebSocket negotiation",
        ));
    }
    if let Some(required) = FilterPipeline::required_body_processing_for_response(extensions, resp) {
        warn!(
            listener,
            filter = required.filter_name(),
            filter_id = required.filter_id(),
            phase = required.phase(),
            "WebSocket 101 refused because it would bypass required body processing"
        );
        return Err(local(
            "upgrade_requires_body_processing",
            "WebSocket 101 conflicts with required HTTP body processing",
        ));
    }
    upgrade::validate_switch_headers(&resp.headers).map_err(|reason| {
        warn!(
            error = reason,
            "upstream WebSocket response failed handshake validation"
        );
        local("upgrade_response_invalid", reason)
    })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    /// The accept value RFC 6455 derives from the sample nonce.
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    #[test]
    fn upstream_head_is_admitted_only_as_the_switch_that_was_offered() {
        let offer = offer();
        let valid = switch_headers(ACCEPT);
        let wrong_accept = switch_headers("AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        // (status, version, headers, offered) -> switched, or the refusal code
        for (status, version, headers, offered, expected) in [
            (200, Version::HTTP_11, &valid, true, Ok(false)),
            (200, Version::HTTP_2, &valid, false, Ok(false)),
            (101, Version::HTTP_11, &valid, true, Ok(true)),
            (101, Version::HTTP_11, &valid, false, Err("upgrade_unsolicited_101")),
            (101, Version::HTTP_2, &valid, true, Err("upgrade_response_invalid")),
            (
                101,
                Version::HTTP_11,
                &wrong_accept,
                true,
                Err("upgrade_response_invalid"),
            ),
            (
                101,
                Version::HTTP_11,
                &HeaderMap::new(),
                true,
                Err("upgrade_response_invalid"),
            ),
        ] {
            let status = StatusCode::from_u16(status).unwrap();
            let admitted = admit_upstream(status, version, headers, offered.then_some(&offer));
            assert_refusal(admitted, &expected, ExchangeFault::UpstreamUpgrade, status, offered);
        }
    }

    #[test]
    fn filtered_head_must_keep_the_switch_the_upstream_made() {
        let upstream = switch_headers(ACCEPT);
        let mut renegotiated = upstream.clone();
        renegotiated.insert("sec-websocket-protocol", "chat".parse().unwrap());
        let mut no_connection = upstream.clone();
        no_connection.remove(http::header::CONNECTION);
        // (upstream switched, filtered status, filtered headers) -> refusal code
        for (switched, status, headers, expected) in [
            (false, 200, &HeaderMap::new(), Ok(())),
            (true, 101, &upstream, Ok(())),
            (true, 200, &upstream, Err("upgrade_response_status_modified")),
            (false, 101, &upstream, Err("upgrade_synthesized_101")),
            (true, 101, &renegotiated, Err("upgrade_response_invalid")),
            (true, 101, &no_connection, Err("upgrade_response_invalid")),
        ] {
            let resp = Response {
                headers: headers.clone(),
                status: StatusCode::from_u16(status).unwrap(),
            };
            let admitted = admit_filtered(switched, &upstream, &resp, &RequestExtensions::new(), "test");
            assert_refusal(admitted, &expected, ExchangeFault::LocalUpgrade, resp.status, switched);
        }
    }

    /// Assert the admission result, and that a refusal blames `fault`.
    fn assert_refusal<T: PartialEq + std::fmt::Debug>(
        admitted: Result<T, SwitchRefusal>,
        expected: &Result<T, &str>,
        fault: ExchangeFault,
        status: StatusCode,
        flag: bool,
    ) {
        let refused_by = admitted.as_ref().err().map(|refusal| refusal.fault);
        assert_eq!(&admitted.map_err(|refusal| refusal.code), expected, "{status} {flag}");
        assert!(refused_by.is_none_or(|by| by == fault), "{status} {flag}: fault");
    }

    /// The offer a client makes with the RFC 6455 sample nonce.
    fn offer() -> WebSocketOffer {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::UPGRADE, "websocket".parse().unwrap());
        headers.insert(http::header::CONNECTION, "Upgrade".parse().unwrap());
        headers.insert("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap());
        headers.insert("sec-websocket-version", "13".parse().unwrap());
        upgrade::classify_request(&headers, &http::Method::GET, Version::HTTP_11, true)
            .unwrap()
            .unwrap()
    }

    /// Switching response headers carrying `accept`.
    fn switch_headers(accept: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::UPGRADE, "websocket".parse().unwrap());
        headers.insert(http::header::CONNECTION, "Upgrade".parse().unwrap());
        headers.insert("sec-websocket-accept", accept.parse().unwrap());
        headers
    }
}
