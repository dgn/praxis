// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Backend-neutral decisions about one proxied HTTP exchange.
//!
//! The Pingora and hyper adapters translate their own types and carry out
//! what this module decides; rules about an exchange live here once, where
//! they can be tested without a session.

mod fault;
pub(crate) mod headers;
pub(crate) mod passive_health;
pub(crate) mod reply;
pub(crate) mod response_head;
pub(crate) mod response_trailers;
pub(crate) mod retry;
#[cfg(feature = "pingora")]
pub(crate) mod switch;
pub(crate) mod via;

pub(crate) use fault::ExchangeFault;
