// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pingora's `request_body_filter` hook over `exchange::request_body`.

use bytes::Bytes;
use praxis_filter::FilterPipeline;

use crate::http::{exchange::request_body::run_request_body, pingora::context::PingoraRequestCtx};

/// Run body filters and defer rejection delivery until the upstream is released.
pub(in crate::http) async fn execute(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<()> {
    let Err(halt) = run_request_body(pipeline, body, end_of_stream, ctx).await else {
        // Pingora treats None as upstream EOF, even before downstream EOS.
        // An empty chunk instead keeps a withheld buffered upload open.
        if !end_of_stream && body.is_none() {
            *body = Some(Bytes::new());
        }
        return Ok(());
    };
    ctx.request_body_buffer = None;
    ctx.pending_rejection = halt.rejection;
    let etype = halt.status.map_or(
        pingora_core::ErrorType::InternalError,
        pingora_core::ErrorType::HTTPStatus,
    );
    // Pingora's H2 body loop propagates downstream errors; other sources
    // are treated as upstream write failures and swallowed.
    Err(pingora_core::Error::explain(etype, halt.reason).into_down())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::field_reassign_with_default,
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn withheld_request_chunks_do_not_signal_upstream_eof() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let mut pipeline = FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())?;
        pipeline.apply_body_limits(Some(10), None, false)?;
        let mut ctx = PingoraRequestCtx::default();
        ctx.request_snapshot = Some(praxis_filter::Request {
            method: http::Method::POST,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
        });
        ctx.request_body_mode = praxis_filter::BodyMode::StreamBuffer { max_bytes: Some(10) };
        let mut body = Some(Bytes::from_static(b"hello"));
        execute(&pipeline, &mut body, false, &mut ctx).await?;
        assert_eq!(body, Some(Bytes::new()), "None would terminate the upstream body");
        let mut end = None;
        execute(&pipeline, &mut end, true, &mut ctx).await?;
        assert_eq!(
            end.as_deref(),
            Some(b"hello".as_slice()),
            "EOS releases the complete body"
        );
        let mut empty_end = None;
        let mut empty_ctx = PingoraRequestCtx::default();
        empty_ctx.request_snapshot = ctx.request_snapshot.clone();
        execute(&pipeline, &mut empty_end, true, &mut empty_ctx).await?;
        assert_eq!(empty_end, None, "a real empty EOS keeps its end marker");
        Ok(())
    }

    #[tokio::test]
    async fn streaming_rejection_is_deferred_until_the_error_boundary()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut pipeline = FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())?;
        pipeline.apply_body_limits(Some(10), None, false)?;
        let mut ctx = PingoraRequestCtx::default();
        ctx.request_body_mode = praxis_filter::BodyMode::SizeLimit { max_bytes: 10 };
        let mut body = Some(Bytes::from_static(b"hello world"));

        let error = execute(&pipeline, &mut body, false, &mut ctx)
            .await
            .err()
            .ok_or("overflow must cross the error boundary")?;

        assert_eq!(error.etype(), &pingora_core::ErrorType::HTTPStatus(413));
        assert_eq!(
            error.esource(),
            &pingora_core::ErrorSource::Downstream,
            "the local halt must escape Pingora's H2 request-body loop"
        );
        assert_eq!(
            ctx.pending_rejection.as_ref().map(|rejection| rejection.status),
            Some(413),
            "the final error handler must receive the rejection"
        );
        Ok(())
    }
}
