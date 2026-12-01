// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Backend-neutral decisions about one proxied HTTP exchange.
//!
//! The Pingora and hyper adapters translate their own types and carry out
//! what this module decides; rules about an exchange live here once, where
//! they can be tested without a session.

pub(crate) mod attempt_spans;
pub(crate) mod body_handling;
pub(crate) mod body_util;
pub(crate) mod context;
mod fault;
pub(crate) mod header_mutations;
pub(crate) mod headers;
pub(crate) mod inbound_admission;
pub(crate) mod logging_util;
pub(crate) mod max_forwards;
pub(crate) mod passive_health;
pub(crate) mod path_traversal;
pub(crate) mod pre_read;
pub(crate) mod reply;
pub(crate) mod request_body;
pub(crate) mod request_head;
pub(crate) mod request_metrics;
pub(crate) mod request_pipeline;
pub(crate) mod request_utils;
pub(crate) mod response_body;
pub(crate) mod response_filters;
pub(crate) mod response_head;
pub(crate) mod response_trailer_filter;
pub(crate) mod response_trailers;
pub(crate) mod retry;
pub(crate) mod spans;
#[cfg(feature = "pingora")]
pub(crate) mod switch;
pub(crate) mod terminal_responses;
pub(crate) mod upstream_attempt;
pub(crate) mod upstream_request;
pub(crate) mod via;

pub(crate) use fault::ExchangeFault;
