// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Policy-aware retry decision engine, shared by both backends.
//!
//! Retry logic lives on the Praxis side of the backend boundary: given
//! an upstream failure outcome, this engine decides whether to retry and
//! how long to wait, applying the configured [`RetryPolicy`](praxis_core::config::RetryPolicy) (retriable
//! conditions and backoff) against per-cluster [`ClusterRetryState`](praxis_core::retry::ClusterRetryState) so
//! that retries cannot amplify upstream load without bound.

use std::{sync::Arc, time::Duration};

#[cfg(test)]
use praxis_core::config::{BackoffConfig, RetriableCondition};
pub(crate) use praxis_core::retry::{RetryDecision, RetryOutcome};
#[cfg(test)]
use praxis_core::retry::{compute_backoff, is_retriable};
use praxis_core::{
    config::RetryPolicy,
    retry::{AdmissionLease, ClusterRetryState, RetryAttempt},
};
use tracing::{debug, warn};

use crate::http::pingora::{context::PingoraRequestCtx, metrics};

// -----------------------------------------------------------------------------
// Decision
// -----------------------------------------------------------------------------

/// A streamed writer's first output has no authoritative Pingora replay copy.
pub(crate) fn streaming_writer_cannot_replay(ctx: &PingoraRequestCtx) -> bool {
    ctx.streaming_request_writer_ran
        && ctx.retained_pre_read_body.is_none()
        && ctx.retained_adapted_request_body.is_none()
}

/// Larger of the original input and the final authoritative representation.
///
/// The adapted body, when present, supersedes the earlier canonical body.
pub(crate) fn replay_body_size(ctx: &PingoraRequestCtx) -> u64 {
    let transformed = ctx
        .adapted_request_body_len
        .or(ctx.mutated_request_body_len)
        .unwrap_or(0);
    ctx.request_body_bytes
        .max(u64::try_from(transformed).unwrap_or(u64::MAX))
}

/// Retry decision over `ctx` and `policy`. Does not mutate `ctx`, but a
/// passing budget check consumes one token from `budget`; callers must not
/// re-invoke this for the same failure.
///
/// Gathers the attempt facts from `ctx` and delegates to
/// [`praxis_core::retry::should_retry`], which owns the guard sequence.
#[must_use]
pub(crate) fn should_retry(
    ctx: &PingoraRequestCtx,
    policy: &RetryPolicy,
    outcome: RetryOutcome,
    budget: Option<&ClusterRetryState>,
) -> RetryDecision {
    let attempt = RetryAttempt {
        retries: ctx.retries,
        idempotent: ctx.request_is_idempotent,
        // Adapted length (selected-upstream phase, #1139) supersedes the
        // pre-read mutated length; retry accounting uses the larger of the
        // original downstream body and the final transformed body.
        replay_body_bytes: replay_body_size(ctx),
        replay_safe: !streaming_writer_cannot_replay(ctx),
        elapsed: ctx.request_start.elapsed(),
    };
    praxis_core::retry::should_retry(&attempt, policy, outcome, budget)
}

// -----------------------------------------------------------------------------
// Engine
// -----------------------------------------------------------------------------

/// Shared legacy-default retry policy for requests that carry none.
pub(crate) fn legacy_default_policy() -> Arc<RetryPolicy> {
    static LEGACY_DEFAULT: std::sync::LazyLock<Arc<RetryPolicy>> =
        std::sync::LazyLock::new(|| Arc::new(RetryPolicy::legacy_default()));
    Arc::clone(&LEGACY_DEFAULT)
}

/// Record an upstream failure classified as `outcome` and decide, under the
/// request's retry policy, whether to retry it; the backend-neutral core of
/// `handle_connect_failure`.
///
/// A `true` result has already counted the retry, armed its backoff and,
/// under a configured policy, cleared the failed upstream for reselection.
#[expect(clippy::too_many_lines, reason = "sequential guard checks")]
pub(crate) fn connect_failure_retry(ctx: &mut PingoraRequestCtx, outcome: RetryOutcome) -> bool {
    let cluster = ctx.metrics_cluster_shared.clone().unwrap_or_else(metrics::cluster_none);
    if let Some(start) = ctx.upstream_connect_start.take() {
        metrics::record_upstream_connect_duration(cluster.clone(), start.elapsed().as_secs_f64());
    }
    metrics::record_upstream_connect_failure(cluster.clone());

    let policy = ctx.retry_policy.clone().unwrap_or_else(legacy_default_policy);
    let decision = should_retry(ctx, &policy, outcome, budget_state(ctx));

    match decision {
        RetryDecision::Retry { backoff } => {
            arm_retry(ctx, &policy, backoff);
            let upstream_address = ctx
                .upstream_for_retry
                .as_ref()
                .map_or("unknown", |u| u.address.as_ref());
            debug!(
                retries = ctx.retries,
                max = policy.effective_max_retries(),
                ?backoff,
                upstream_address,
                "retrying after connect failure"
            );
            true
        },
        RetryDecision::DoNotRetry => {
            if ctx.retries > 0 {
                warn!(
                    retries = ctx.retries,
                    max = policy.effective_max_retries(),
                    upstream_address = ctx
                        .upstream_for_retry
                        .as_ref()
                        .map_or("unknown", |u| u.address.as_ref()),
                    "retry limit exhausted"
                );
            }
            record_retry_exhausted_if_attempted(ctx, cluster);
            // Pingora may mark some errors retriable by default; the caller
            // clears the flag so the policy decision is authoritative.
            false
        },
    }
}

/// Decide whether an upstream response `status` should be retried instead
/// of forwarded; the backend-neutral core of `maybe_retry_response`.
///
/// A `true` result has already counted the retry, armed its backoff and,
/// under a configured policy, cleared the failed upstream for reselection.
pub(crate) fn response_status_retry(ctx: &mut PingoraRequestCtx, status: u16) -> bool {
    let policy = ctx.retry_policy.clone().unwrap_or_else(legacy_default_policy);
    let outcome = RetryOutcome::StatusCode(status);
    let decision = should_retry(ctx, &policy, outcome, budget_state(ctx));
    match decision {
        RetryDecision::Retry { backoff } => {
            arm_retry(ctx, &policy, backoff);
            debug!(
                status,
                retries = ctx.retries,
                max = policy.effective_max_retries(),
                ?backoff,
                "retrying after retriable response status"
            );
            true
        },
        RetryDecision::DoNotRetry => false,
    }
}

/// Count an admitted retry: arm its backoff, remember the failed endpoint
/// and, under a configured policy, clear it for reselection.
fn arm_retry(ctx: &mut PingoraRequestCtx, policy: &RetryPolicy, backoff: Duration) {
    ctx.retries += 1;
    ctx.pending_backoff = Some(backoff);
    // Legacy (unconfigured) policies keep the historical
    // retry-same-endpoint behavior; only operator-configured
    // policies opt into endpoint reselection.
    ctx.reselect_on_retry = policy.configured;
    if let Some(upstream) = ctx.upstream_for_retry.as_ref() {
        let addr = Arc::clone(&upstream.address);
        if !ctx.attempted_endpoints.iter().any(|e| e.as_ref() == addr.as_ref()) {
            ctx.attempted_endpoints.push(addr);
        }
    }
    // Under reselection, release the failed endpoint's in-flight
    // counter and clear the saved upstream so upstream_peer picks an
    // alternate host. Legacy same-endpoint retries keep the saved
    // upstream (and its counter) for the next attempt.
    if policy.configured {
        clear_for_reselection(ctx);
    }
}

/// The cluster counter the retry budget reads, when this request holds a
/// lease on one.
fn budget_state(ctx: &PingoraRequestCtx) -> Option<&ClusterRetryState> {
    ctx.cluster_admission.as_deref().map(AdmissionLease::state)
}

/// Give the cluster admission slot and selected endpoint back, if still held.
///
/// Releasing a lease twice is a no-op, so this runs safely after a phase
/// that already released, and after one that was cancelled before it could.
pub(crate) fn release_retry_state(ctx: &mut PingoraRequestCtx) {
    if let Some(lease) = ctx.cluster_admission.take()
        && lease.release()
        && ctx.filter_metadata.contains_key("lb.selected")
        && let (Some(reselector), Some(upstream)) = (
            ctx.endpoint_reselector.as_ref(),
            ctx.upstream_for_retry.as_ref().or(ctx.upstream.as_ref()),
        )
    {
        reselector.release(&upstream.address);
    }
}

/// Release the failed endpoint's in-flight counter and clear the saved
/// upstream so the next attempt reselects, keeping the SNI that attempt
/// presented for the reselected upstream to reuse.
fn clear_for_reselection(ctx: &mut PingoraRequestCtx) {
    let failed = ctx.upstream_for_retry.take();
    // Body hooks restore a copy here; it must not outlive the attempt's endpoint counter.
    ctx.upstream = None;
    if let Some(upstream) = failed.as_ref()
        && let Some(reselector) = ctx.endpoint_reselector.as_ref()
    {
        reselector.release(&upstream.address);
    }
    ctx.prior_attempt_sni = failed
        .as_ref()
        .and_then(|upstream| upstream.tls.as_ref())
        .and_then(|tls| tls.sni())
        .map(Arc::from);
}

/// Record `result=exhausted` only when at least one retry was already attempted.
fn record_retry_exhausted_if_attempted(ctx: &PingoraRequestCtx, cluster: ::metrics::SharedString) {
    if ctx.retries > 0 {
        metrics::record_upstream_retry(cluster, metrics::RETRY_RESULT_EXHAUSTED);
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use praxis_core::config::HttpStatusCode;

    use super::*;

    fn ctx_idempotent() -> PingoraRequestCtx {
        let mut ctx = PingoraRequestCtx::default();
        ctx.request_is_idempotent = true;
        ctx
    }

    #[test]
    fn status5xx_and_explicit_codes_are_or_combined() {
        let policy = RetryPolicy {
            retriable_status_codes: vec![HttpStatusCode::try_from(429).unwrap()],
            retriable_conditions: vec![RetriableCondition::Status5xx],
            ..RetryPolicy::legacy_default()
        };
        assert!(is_retriable(&policy, RetryOutcome::StatusCode(503)));
        assert!(is_retriable(&policy, RetryOutcome::StatusCode(429)));
        assert!(!is_retriable(&policy, RetryOutcome::StatusCode(404)));
    }

    #[test]
    fn connect_failure_requires_condition() {
        let policy = RetryPolicy {
            retriable_conditions: vec![RetriableCondition::Status5xx],
            ..RetryPolicy::legacy_default()
        };
        assert!(!is_retriable(&policy, RetryOutcome::ConnectFailure));
        assert!(is_retriable(
            &RetryPolicy::legacy_default(),
            RetryOutcome::ConnectFailure
        ));
    }

    #[test]
    fn should_retry_respects_max_retries() {
        let mut ctx = ctx_idempotent();
        ctx.retries = 3;
        let decision = should_retry(&ctx, &RetryPolicy::legacy_default(), RetryOutcome::ConnectFailure, None);
        assert_eq!(decision, RetryDecision::DoNotRetry);
    }

    #[test]
    fn should_retry_blocks_non_idempotent() {
        let ctx = PingoraRequestCtx::default();
        let decision = should_retry(&ctx, &RetryPolicy::legacy_default(), RetryOutcome::ConnectFailure, None);
        assert_eq!(decision, RetryDecision::DoNotRetry);
    }

    #[test]
    fn should_retry_allows_non_idempotent_with_opt_in() {
        let ctx = PingoraRequestCtx::default();
        let policy = RetryPolicy {
            allow_non_idempotent: Some(true),
            ..RetryPolicy::legacy_default()
        };
        let decision = should_retry(&ctx, &policy, RetryOutcome::ConnectFailure, None);
        assert!(matches!(decision, RetryDecision::Retry { .. }));
    }

    #[test]
    fn should_retry_blocks_oversized_body() {
        let mut ctx = ctx_idempotent();
        ctx.request_body_bytes = 100_000;
        let decision = should_retry(&ctx, &RetryPolicy::legacy_default(), RetryOutcome::ConnectFailure, None);
        assert_eq!(decision, RetryDecision::DoNotRetry);
    }

    /// Check that a retained representation makes a connection retry safe.
    fn assert_body_retryable(ctx: &PingoraRequestCtx, policy: &RetryPolicy, reason: &str) {
        assert!(
            matches!(
                should_retry(ctx, policy, RetryOutcome::ConnectFailure, None),
                RetryDecision::Retry { .. }
            ),
            "{reason}"
        );
    }

    #[test]
    fn streamed_writer_requires_an_authoritative_replay_body() {
        let policy = RetryPolicy::legacy_default();
        let mut ctx = ctx_idempotent();
        assert_body_retryable(
            &ctx,
            &policy,
            "a writer that has not run does not block a connection retry",
        );
        ctx.streaming_request_writer_ran = true;
        assert_eq!(
            should_retry(&ctx, &policy, RetryOutcome::ConnectFailure, None),
            RetryDecision::DoNotRetry,
            "unretained streamed output cannot be replayed safely"
        );
        ctx.retained_pre_read_body = Some(std::collections::VecDeque::new());
        assert_body_retryable(&ctx, &policy, "a retained canonical body is replayable");
        ctx.retained_pre_read_body = None;
        ctx.retained_adapted_request_body = Some(std::collections::VecDeque::new());
        assert_body_retryable(&ctx, &policy, "a retained adapted body is replayable");
    }

    #[test]
    fn should_retry_blocks_when_budget_exhausted() {
        use praxis_core::{config::RetryBudgetConfig, retry::ClusterRetryState};
        let cfg = RetryBudgetConfig {
            percent: praxis_core::config::BudgetPercent::try_from(0.0).unwrap(),
            min_retries_per_second: 0,
        };
        let state = ClusterRetryState::new(Some(&cfg));
        while state.budget().try_acquire() {}
        let ctx = ctx_idempotent();
        let policy = RetryPolicy {
            retry_budget: Some(cfg),
            ..RetryPolicy::legacy_default()
        };
        let decision = should_retry(&ctx, &policy, RetryOutcome::ConnectFailure, Some(&state));
        assert_eq!(decision, RetryDecision::DoNotRetry);
    }

    #[test]
    fn should_retry_blocks_when_request_timeout_exceeded() {
        let mut ctx = ctx_idempotent();
        ctx.request_start = std::time::Instant::now() - Duration::from_secs(10);
        let policy = RetryPolicy {
            request_timeout_ms: Some(1000),
            ..RetryPolicy::legacy_default()
        };
        let decision = should_retry(&ctx, &policy, RetryOutcome::ConnectFailure, None);
        assert_eq!(decision, RetryDecision::DoNotRetry);
    }

    #[test]
    fn compute_backoff_respects_max() {
        let cfg = BackoffConfig {
            base_interval_ms: 100,
            max_interval_ms: 200,
        };
        for attempt in 1..10 {
            let d = compute_backoff(attempt, Some(&cfg));
            assert!(d <= Duration::from_millis(200));
        }
    }

    #[test]
    fn legacy_policy_retries_connect_failure() {
        let ctx = ctx_idempotent();
        let decision = should_retry(&ctx, &RetryPolicy::legacy_default(), RetryOutcome::ConnectFailure, None);
        assert!(matches!(decision, RetryDecision::Retry { .. }));
    }

    #[test]
    fn status5xx_yaml_alias_parses() {
        let cond: RetriableCondition = serde_yaml::from_str("status_5xx").unwrap();
        assert_eq!(cond, RetriableCondition::Status5xx);
        let cond: RetriableCondition = serde_yaml::from_str("status5xx").unwrap();
        assert_eq!(cond, RetriableCondition::Status5xx);
    }
    #[test]
    fn unknown_error_types_are_not_retriable() {
        let policy = RetryPolicy::legacy_default();
        assert!(
            !is_retriable(&policy, RetryOutcome::Other),
            "unclassified errors must never be retried"
        );
        let permissive = RetryPolicy {
            retriable_conditions: vec![
                RetriableCondition::ConnectFailure,
                RetriableCondition::Reset,
                RetriableCondition::RefusedStream,
                RetriableCondition::Status5xx,
            ],
            ..RetryPolicy::legacy_default()
        };
        assert!(
            !is_retriable(&permissive, RetryOutcome::Other),
            "even a fully permissive policy must not retry unclassified errors"
        );
    }

    #[test]
    fn should_retry_blocks_when_adapted_body_exceeds_limit() {
        let mut ctx = ctx_idempotent();
        ctx.request_body_bytes = 10; // small original downstream body
        ctx.adapted_request_body_len = Some(100_000); // adaptation expanded it past the limit

        let decision = should_retry(&ctx, &RetryPolicy::legacy_default(), RetryOutcome::ConnectFailure, None);

        assert!(
            matches!(decision, RetryDecision::DoNotRetry),
            "an adapted body over the replay limit must block the retry"
        );
    }

    #[test]
    fn retry_guard_uses_original_and_final_transformed_lengths() {
        let cap = praxis_core::config::DEFAULT_RETRY_BODY_LIMIT_BYTES;
        for (original, mutated, adapted, allowed) in [
            (cap - 1, None, None, true),
            (cap, None, None, true),
            (cap + 1, Some(1), None, false),
            (1, Some(usize::try_from(cap).unwrap()), None, true),
            (1, Some(usize::try_from(cap + 1).unwrap()), None, false),
            (1, Some(usize::try_from(cap + 1).unwrap()), Some(1), true),
            (1, Some(1), Some(usize::try_from(cap + 1).unwrap()), false),
            (cap + 1, Some(1), Some(1), false),
        ] {
            let mut ctx = ctx_idempotent();
            ctx.request_body_bytes = original;
            ctx.mutated_request_body_len = mutated;
            ctx.adapted_request_body_len = adapted;
            let decision = should_retry(&ctx, &RetryPolicy::legacy_default(), RetryOutcome::ConnectFailure, None);
            assert_eq!(
                matches!(decision, RetryDecision::Retry { .. }),
                allowed,
                "original={original}, mutated={mutated:?}, adapted={adapted:?}"
            );
        }
    }
}
