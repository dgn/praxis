// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Upstream peer selection: converts the filter pipeline's [`Upstream`] into a Pingora `HttpPeer`.
//!
//! [`Upstream`]: praxis_core::connectivity::Upstream

#[cfg(any(test, feature = "test-support"))]
use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::{sync::Arc, time::Instant};

use praxis_core::connectivity::Upstream;
use tracing::debug;

use crate::http::pingora::context::PingoraRequestCtx;

// -----------------------------------------------------------------------------
// Test hooks
// -----------------------------------------------------------------------------

/// Test-only: when armed, upstream connect retries park until released.
#[cfg(any(test, feature = "test-support"))]
pub(crate) static UPSTREAM_RETRY_GATE_ARMED: AtomicBool = AtomicBool::new(false);

/// Park mutex for the test retry gate.
#[cfg(any(test, feature = "test-support"))]
pub(crate) static UPSTREAM_RETRY_GATE_PARK: Mutex<()> = Mutex::new(());

/// Condvar for the test retry gate.
#[cfg(any(test, feature = "test-support"))]
pub(crate) static UPSTREAM_RETRY_GATE_CV: Condvar = Condvar::new();

/// Serializes tests that arm the retry gate.
#[cfg(any(test, feature = "test-support"))]
pub(crate) static UPSTREAM_RETRY_GATE_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Serializes integration tests that arm the upstream retry gate.
///
/// # Panics
///
/// Panics if the lock mutex is poisoned.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn lock_upstream_retry_gate_tests() -> std::sync::MutexGuard<'static, ()> {
    #[expect(clippy::expect_used, reason = "poisoned mutex is unrecoverable")]
    UPSTREAM_RETRY_GATE_TEST_LOCK
        .lock()
        .expect("upstream retry gate test lock")
}

/// Releases an armed upstream-retry wait (see [`arm_upstream_retry_gate`]).
///
/// The gate clears automatically on drop.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct UpstreamRetryGateRelease;

#[cfg(any(test, feature = "test-support"))]
impl Drop for UpstreamRetryGateRelease {
    fn drop(&mut self) {
        clear_upstream_retry_gate_wait();
    }
}

/// Clear the armed flag and wake parked retries.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn clear_upstream_retry_gate_wait() {
    UPSTREAM_RETRY_GATE_ARMED.store(false, Ordering::SeqCst);
    UPSTREAM_RETRY_GATE_CV.notify_all();
}

/// Arm the test gate that blocks upstream connect retries until released.
///
/// # Panics
///
/// Panics if the test-lock mutex is poisoned.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn arm_upstream_retry_gate() -> (std::sync::MutexGuard<'static, ()>, UpstreamRetryGateRelease) {
    let guard = lock_upstream_retry_gate_tests();
    UPSTREAM_RETRY_GATE_ARMED.store(true, Ordering::SeqCst);
    (guard, UpstreamRetryGateRelease)
}

/// Park a retry attempt while the test gate is armed.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn wait_for_upstream_retry_gate(retries: u32) {
    if retries > 0 && UPSTREAM_RETRY_GATE_ARMED.load(Ordering::SeqCst) {
        #[expect(clippy::expect_used, reason = "poisoned mutex/condvar is unrecoverable")]
        {
            let mut park = UPSTREAM_RETRY_GATE_PARK.lock().expect("upstream retry gate park lock");
            while UPSTREAM_RETRY_GATE_ARMED.load(Ordering::SeqCst) {
                park = UPSTREAM_RETRY_GATE_CV.wait(park).expect("upstream retry gate wait");
            }
            drop(park);
        }
    }
}

/// The absolute deadline's remaining budget when this attempt selected its
/// upstream. A phase timeout equal to this budget was capped by gRPC.
#[cfg(feature = "pingora")]
pub(crate) struct GrpcDeadlineAttemptBudget(pub(crate) std::time::Duration);

/// What one upstream attempt dials.
pub(crate) struct AttemptTarget<'ctx> {
    /// Whether a hostname may resolve into a private or reserved range
    /// (`insecure_options.allow_private_upstreams` on the pinned pipeline).
    pub(crate) allow_private: bool,

    /// The upstream this attempt connects to.
    pub(crate) upstream: &'ctx Upstream,
}

/// Choose and prepare the upstream for the next attempt: the backend-neutral
/// core of `execute`.
///
/// # Errors
///
/// Returns why there is nothing to dial: no upstream was selected.
#[expect(clippy::too_many_lines, reason = "retry orchestration reads clearer as one function")]
pub(crate) async fn prepare_attempt(ctx: &mut PingoraRequestCtx) -> Result<AttemptTarget<'_>, String> {
    #[cfg(any(test, feature = "test-support"))]
    wait_for_upstream_retry_gate(ctx.retries);

    if let Some(backoff) = ctx.pending_backoff.take()
        && !backoff.is_zero()
    {
        debug!(?backoff, "applying retry backoff");
        tokio::time::sleep(backoff).await;
    }

    if ctx.reselect_on_retry {
        ctx.reselect_on_retry = false;
        let prior_sni = ctx.prior_attempt_sni.take();
        if let Some(reselector) = ctx.endpoint_reselector.clone() {
            let health = ctx
                .pinned_pipeline
                .as_ref()
                .and_then(|p| p.health_registry())
                .and_then(|reg| ctx.cluster.as_deref().and_then(|c| reg.get(c)));
            if let Some(addr) = reselector.select_address(health, &ctx.attempted_endpoints) {
                debug!(upstream = %addr, "selected alternate host for retry");
                if let Some(prev) = ctx.upstream_for_retry.as_ref() {
                    reselector.release(&prev.address);
                }
                if !ctx.attempted_endpoints.iter().any(|e| e.as_ref() == addr.as_ref()) {
                    ctx.attempted_endpoints.push(Arc::clone(&addr));
                }
                ctx.selected_endpoint_index = Some(reselected_endpoint_index(health, &addr));
                let mut upstream = reselector.build_upstream(addr);
                carry_forward_sni(&mut upstream, prior_sni);
                apply_per_try_timeout(ctx, &mut upstream);
                ctx.upstream_for_retry = Some(upstream);
            } else {
                debug!("no alternate host available; reusing previous upstream if present");
            }
        }
    }

    ctx.upstream_connect_start = Some(Instant::now());

    if ctx.upstream_for_retry.is_none() {
        let mut upstream = ctx.upstream.take();
        if let Some(ref mut u) = upstream {
            apply_per_try_timeout(ctx, u);
        }
        ctx.upstream_for_retry = upstream;
    }

    if ctx.upstream_for_retry.is_some() {
        // Record that a peer was resolved for this attempt. Sticky for the
        // request: a later retry that clears upstream_for_retry to force
        // reselection must not erase the "upstream was contacted" signal that
        // response-phase health accounting relies on.
        ctx.upstream_contacted = true;
    }
    // Re-shrink the transport budget on every attempt: a retry reuses the
    // first attempt's upstream, whose timeouts were sized to the deadline as
    // it stood then, and would otherwise outlast it.
    if let Some(deadline) = ctx.extensions.get::<praxis_core::grpc::GrpcDeadline>().copied()
        && let Some(upstream) = ctx.upstream_for_retry.as_mut()
        && let Some(remaining) = deadline.remaining()
    {
        apply_grpc_deadline(remaining, upstream);
        #[cfg(feature = "pingora")]
        ctx.extensions.insert(GrpcDeadlineAttemptBudget(remaining));
    }

    let upstream = ctx.upstream_for_retry.as_ref().ok_or_else(|| {
        let cluster = &ctx.cluster;
        format!("no upstream selected (cluster: {cluster:?}); is a load_balancer configured?")
    })?;

    // `allow_private_upstreams` is carried on the pipeline pinned for this
    // request, so a hot reload that flips the flag applies with the swapped
    // pipeline and cannot change mid-request. An unpinned pipeline fails closed.
    let allow_private = ctx
        .pinned_pipeline
        .as_ref()
        .is_some_and(|pipeline| pipeline.allow_private_upstreams());

    Ok(AttemptTarget {
        allow_private,
        upstream,
    })
}

/// Resolve the passive-health endpoint index for a reselected address.
///
/// Passive health records the final attempt's outcome against
/// `selected_endpoint_index`, so after reselection it must name the endpoint
/// that actually served the request, not the originally selected one.
/// Mirrors the `load_balancer`'s initial selection: `usize::MAX` (address not
/// in the registry) makes `record_passive_health` a no-op rather than
/// crediting or faulting the wrong index.
pub(crate) fn reselected_endpoint_index(health: Option<&praxis_core::health::ClusterHealthState>, addr: &str) -> usize {
    health.and_then(|h| h.endpoint_index(addr)).unwrap_or(usize::MAX)
}

/// Shrink this attempt's connection budget to what is left of the gRPC
/// deadline.
///
/// Runs after [`apply_per_try_timeout`] so a configured per-try timeout
/// can only tighten the deadline, never reach past it. Because
/// `upstream_peer` runs once per attempt against the same absolute
/// instant, each retry gets a smaller budget rather than restarting the
/// client's clock.
pub(crate) fn apply_grpc_deadline(remaining: std::time::Duration, upstream: &mut Upstream) {
    let opts = Arc::make_mut(&mut upstream.connection);
    opts.connection_timeout = Some(shorter(opts.connection_timeout, remaining));
    opts.total_connection_timeout = Some(shorter(opts.total_connection_timeout, remaining));
    opts.read_timeout = Some(shorter(opts.read_timeout, remaining));
    opts.write_timeout = Some(shorter(opts.write_timeout, remaining));
}

/// The shorter of a configured timeout and the remaining deadline.
pub(crate) fn shorter(configured: Option<std::time::Duration>, remaining: std::time::Duration) -> std::time::Duration {
    configured.map_or(remaining, |configured| configured.min(remaining))
}

/// Keep the SNI the previous attempt presented when a reselected endpoint's
/// cluster TLS names none. The first selection fills a missing SNI from the
/// cluster authority or the request `Host`; without this the retry would
/// derive one from the new endpoint address and an SNI-routed upstream would
/// see a different name.
pub(crate) fn carry_forward_sni(upstream: &mut Upstream, prior_sni: Option<Arc<str>>) {
    if let Some(sni) = prior_sni
        && let Some(tls) = upstream.tls.as_mut()
        && tls.sni().is_none()
    {
        tls.set_sni(sni);
    }
}

/// Override connection/read timeouts with the policy's per-try timeout when set.
pub(crate) fn apply_per_try_timeout(ctx: &PingoraRequestCtx, upstream: &mut Upstream) {
    let Some(policy) = ctx.retry_policy.as_ref() else {
        return;
    };
    let Some(per_try_ms) = policy.per_try_timeout_ms else {
        return;
    };
    let opts = Arc::make_mut(&mut upstream.connection);
    let timeout = std::time::Duration::from_millis(per_try_ms);
    opts.connection_timeout = Some(timeout);
    opts.total_connection_timeout = Some(timeout);
    opts.read_timeout = Some(timeout);
    opts.write_timeout = Some(timeout);
}
