// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase filter execution.
//!
//! The request phase is decomposed into themed sibling modules: the
//! `pipeline` module holds the entry point and pipeline runner, and
//! delegates validation, pre-read buffering, header mutation, body
//! handling, request-scoped utilities, and terminal response delivery to
//! the remaining modules.

/// Pre-read error classification and client disconnect handling.
#[cfg(feature = "pingora")]
mod error_handling;
/// Header mutation application for pre-read and request-phase filters.
#[cfg(any(feature = "pingora", test))]
pub(in crate::http) mod header_mutations;
/// Hedged upstream attempts for a route that configured `hedge_policy`.
#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
mod hedge;
/// Request-phase entry point and pipeline runner.
#[cfg(any(feature = "pingora", test))]
pub(in crate::http) mod pipeline;
/// Request-head phase execution, before `StreamBuffer` pre-read.
#[cfg(feature = "pingora")]
pub(in crate::http) mod request_head;
/// Request utilities: span creation, snapshotting, and validation.
#[cfg(any(feature = "pingora", test))]
pub(in crate::http) mod request_utils;
/// StreamBuffer pre-read logic and TRACE response construction.
#[cfg(any(feature = "pingora", test))]
pub(in crate::http) mod stream_buffer;
/// Terminal response delivery (buffered and streaming).
#[cfg(feature = "pingora")]
pub(in crate::http) mod terminal_responses;
/// Max-Forwards handling for TRACE and OPTIONS.
#[cfg(feature = "pingora")]
pub(in crate::http) mod validation;

#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
pub(in crate::http) use hedge::dispatch as dispatch_hedged;
#[cfg(feature = "pingora")]
pub(in crate::http) use pipeline::execute;

#[cfg(feature = "managed-websocket")]
mod managed_websocket;
