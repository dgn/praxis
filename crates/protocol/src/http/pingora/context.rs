// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! The per-request context under its original path and name.
//!
//! The context is shared by both backends and lives in `http::exchange`;
//! this module keeps `PingoraRequestCtx` for the Pingora handler and for
//! callers outside the crate.

pub use crate::http::exchange::context::RequestCtx as PingoraRequestCtx;
