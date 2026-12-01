// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Hop-by-hop stripping adapters over [`praxis_core::next_hop_headers`].
//!
//! Pingora request/response types implement [`praxis_core::next_hop_headers::HopByHopTarget`] and
//! `RemoveHeader`; header-map call sites use `exchange::headers`.

use http::HeaderMap;
use pingora_http::{RequestHeader, ResponseHeader};
use praxis_core::next_hop_headers::{HopByHopTarget, strip_reserved_target};

/// Local wrapper so [`HopByHopTarget`] can be implemented for Pingora types.
pub(crate) struct RequestHop<'a>(pub &'a mut RequestHeader);

impl HopByHopTarget for RequestHop<'_> {
    fn headers(&self) -> &HeaderMap {
        &self.0.headers
    }

    fn remove_by_name(&mut self, name: &str) {
        drop(self.0.remove_header(name));
    }

    fn insert_transfer_encoding_chunked(&mut self) {
        drop(self.0.insert_header(http::header::TRANSFER_ENCODING, "chunked"));
    }
}

/// Local wrapper so [`HopByHopTarget`] can be implemented for Pingora types.
pub(crate) struct ResponseHop<'a>(pub &'a mut ResponseHeader);

impl HopByHopTarget for ResponseHop<'_> {
    fn headers(&self) -> &HeaderMap {
        &self.0.headers
    }

    fn remove_by_name(&mut self, name: &str) {
        drop(self.0.remove_header(name));
    }

    fn insert_transfer_encoding_chunked(&mut self) {
        drop(self.0.insert_header(http::header::TRANSFER_ENCODING, "chunked"));
    }
}

/// Strip reserved internal headers on Pingora request/response header types.
pub(crate) trait RemoveHeader {
    /// Strip reserved internal headers before forwarding to upstream or client.
    fn strip_reserved_internal(&mut self);
}

impl RemoveHeader for RequestHeader {
    fn strip_reserved_internal(&mut self) {
        strip_reserved_target(&mut RequestHop(self));
    }
}

impl RemoveHeader for ResponseHeader {
    fn strip_reserved_internal(&mut self) {
        strip_reserved_target(&mut ResponseHop(self));
    }
}
