//! Thread-safe, single-use pending approval store with TTL and TOCTOU revalidation.
//!
//! Every policy-allowed [`OperationPreview`] registers a single-use entry keyed
//! by `preview_id` with a fresh UUID `approval_nonce`, a canonical SHA-256
//! `request_digest`, and an explicit expiration timestamp. Consuming a decision
//! removes the pending entry atomically under a mutex, enforces exact digest and
//! nonce matching, rejects expired approvals, and re-runs policy validation
//! before releasing control for execution.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use uuid::Uuid;

use crate::contracts::{
    DecisionKind, OperationPreview, OperationRequest, PermissionDecision, PolicyCheckResult,
};

/// Default time-to-live for pending user approvals in seconds.
pub const DEFAULT_APPROVAL_TTL_SECS: i64 = 120;

/// Clock callback type enabling deterministic time injection in tests.
pub type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

#[derive(Debug, Clone)]
struct PendingApproval {
    request: OperationRequest,
    request_digest: String,
    approval_nonce: String,
    expires_at: DateTime<Utc>,
}

/// Validated execution bundle returned after single-use approval consumption.
#[derive(Debug, Clone)]
pub struct ApprovedExecution {
    pub request: OperationRequest,
    pub policy: PolicyCheckResult,
}

/// Reason a [`PermissionDecision`] did not authorize execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalFailure {
    Rejected {
        preview_id: String,
        request_id: String,
        request_digest: String,
        operation: String,
        reason: String,
    },
    Cancelled {
        preview_id: String,
        request_id: String,
        request_digest: String,
        operation: String,
        reason: String,
    },
    Invalidated {
        preview_id: String,
        request_id: Option<String>,
        request_digest: String,
        operation: Option<String>,
        reason: String,
    },
    PolicyDenied {
        preview_id: String,
        request_id: String,
        request_digest: String,
        operation: String,
        reason: String,
    },
    Internal {
        preview_id: String,
        reason: String,
    },
}

/// Thread-safe store of single-use pending operation approvals.
pub struct ApprovalStore {
    pending: Mutex<HashMap<String, PendingApproval>>,
    ttl_seconds: i64,
    clock: ClockFn,
}

impl ApprovalStore {
    /// Creates an [`ApprovalStore`] using the system UTC clock and `ttl_seconds`.
    pub fn new(ttl_seconds: i64) -> Self {
        Self::with_clock(ttl_seconds, Arc::new(Utc::now))
    }

    /// Creates an [`ApprovalStore`] with a custom clock function for testing.
    pub fn with_clock(ttl_seconds: i64, clock: ClockFn) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            ttl_seconds: ttl_seconds.max(1),
            clock,
        }
    }

    /// Evaluates `request` with `build_fn`, and if allowed, stores a single-use
    /// pending approval entry with a fresh UUID `approval_nonce`.
    ///
    /// Denied requests never receive an `approval_nonce` and are never added to
    /// the pending store.
    pub fn register_preview<F>(
        &self,
        request: OperationRequest,
        build_fn: F,
    ) -> Result<(PolicyCheckResult, OperationPreview), String>
    where
        F: FnOnce(
            &OperationRequest,
            String,
            Option<String>,
            String,
        ) -> (PolicyCheckResult, OperationPreview),
    {
        let preview_id = Uuid::new_v4().to_string();
        let approval_nonce = Uuid::new_v4().to_string();
        let now = (self.clock)();
        let expires_at = now + Duration::seconds(self.ttl_seconds);
        let expires_at_utc = expires_at.to_rfc3339_opts(SecondsFormat::Secs, true);

        let (policy, preview) = build_fn(
            &request,
            preview_id.clone(),
            Some(approval_nonce.clone()),
            expires_at_utc,
        );

        if policy.allowed {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| "ApprovalStore mutex poisoned.".to_owned())?;
            guard.insert(
                preview_id,
                PendingApproval {
                    request,
                    request_digest: policy.request_digest.clone(),
                    approval_nonce,
                    expires_at,
                },
            );
        }

        Ok((policy, preview))
    }

    /// Atomically consumes a pending approval and revalidates digest, nonce,
    /// expiration, and policy before execution.
    pub fn consume_and_revalidate<F>(
        &self,
        decision: &PermissionDecision,
        revalidate_fn: F,
    ) -> Result<ApprovedExecution, ApprovalFailure>
    where
        F: FnOnce(&OperationRequest) -> PolicyCheckResult,
    {
        let pending = {
            let mut guard = self.pending.lock().map_err(|_| ApprovalFailure::Internal {
                preview_id: decision.preview_id.clone(),
                reason: "ApprovalStore mutex poisoned.".to_owned(),
            })?;
            guard.remove(&decision.preview_id)
        };

        let Some(entry) = pending else {
            return Err(ApprovalFailure::Invalidated {
                preview_id: decision.preview_id.clone(),
                request_id: None,
                request_digest: decision.request_digest.clone(),
                operation: None,
                reason: "Unknown, expired, or already-consumed preview_id.".to_owned(),
            });
        };

        let op_name = entry.request.operation.canonical_name().to_owned();
        let req_id = entry.request.request_id.clone();

        if entry.request_digest != decision.request_digest {
            return Err(ApprovalFailure::Invalidated {
                preview_id: decision.preview_id.clone(),
                request_id: Some(req_id),
                request_digest: entry.request_digest,
                operation: Some(op_name),
                reason: "Request digest mismatch; approval invalidated.".to_owned(),
            });
        }

        if !constant_time_eq(&entry.approval_nonce, &decision.approval_nonce) {
            return Err(ApprovalFailure::Invalidated {
                preview_id: decision.preview_id.clone(),
                request_id: Some(req_id),
                request_digest: entry.request_digest,
                operation: Some(op_name),
                reason: "Approval nonce mismatch; approval invalidated.".to_owned(),
            });
        }

        match decision.decision {
            DecisionKind::Rejected => {
                return Err(ApprovalFailure::Rejected {
                    preview_id: decision.preview_id.clone(),
                    request_id: req_id,
                    request_digest: entry.request_digest,
                    operation: op_name,
                    reason: decision
                        .reason
                        .clone()
                        .unwrap_or_else(|| "User explicitly rejected operation.".to_owned()),
                });
            }
            DecisionKind::Cancelled => {
                return Err(ApprovalFailure::Cancelled {
                    preview_id: decision.preview_id.clone(),
                    request_id: req_id,
                    request_digest: entry.request_digest,
                    operation: op_name,
                    reason: decision
                        .reason
                        .clone()
                        .unwrap_or_else(|| "User cancelled operation.".to_owned()),
                });
            }
            DecisionKind::Expired => {
                return Err(ApprovalFailure::Invalidated {
                    preview_id: decision.preview_id.clone(),
                    request_id: Some(req_id),
                    request_digest: entry.request_digest,
                    operation: Some(op_name),
                    reason: decision
                        .reason
                        .clone()
                        .unwrap_or_else(|| "Decision indicated preview expired.".to_owned()),
                });
            }
            DecisionKind::Approved => {}
        }

        let now = (self.clock)();
        if now > entry.expires_at {
            return Err(ApprovalFailure::Invalidated {
                preview_id: decision.preview_id.clone(),
                request_id: Some(req_id),
                request_digest: entry.request_digest,
                operation: Some(op_name),
                reason: "Approval preview TTL has expired.".to_owned(),
            });
        }

        // Re-run policy validation immediately prior to execution (TOCTOU guard).
        let recheck = revalidate_fn(&entry.request);
        if !recheck.allowed {
            return Err(ApprovalFailure::PolicyDenied {
                preview_id: decision.preview_id.clone(),
                request_id: req_id,
                request_digest: entry.request_digest,
                operation: op_name,
                reason: recheck
                    .denial_reason
                    .unwrap_or_else(|| "Policy denied operation during revalidation.".to_owned()),
            });
        }

        if recheck.request_digest != entry.request_digest {
            return Err(ApprovalFailure::Invalidated {
                preview_id: decision.preview_id.clone(),
                request_id: Some(req_id),
                request_digest: entry.request_digest,
                operation: Some(op_name),
                reason: "Request digest changed during pre-execution revalidation.".to_owned(),
            });
        }

        Ok(ApprovedExecution {
            request: entry.request,
            policy: recheck,
        })
    }

    /// Returns the number of currently active pending previews (for diagnostics/tests).
    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|guard| guard.len()).unwrap_or(0)
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a_bytes.iter().zip(b_bytes.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;
    use crate::contracts::{OperationType, RequestSource};
    use crate::policy::{build_preview, validate_request};

    fn sample_request() -> OperationRequest {
        OperationRequest {
            request_id: "req-approval-test".to_owned(),
            created_at_utc: "2026-12-15T15:30:00Z".to_owned(),
            source: RequestSource::UserCli,
            user_intent_summary: "Check memory".to_owned(),
            operation: OperationType::SystemMemoryStatus,
            timeout_ms: 5_000,
            max_output_bytes: 65_536,
        }
    }

    #[test]
    fn single_use_enforcement_blocks_replay() {
        let store = ApprovalStore::new(120);
        let (_, preview) = store
            .register_preview(sample_request(), build_preview)
            .expect("register should succeed");
        let decision = PermissionDecision {
            preview_id: preview.preview_id.clone(),
            request_digest: preview.request_digest.clone(),
            approval_nonce: preview
                .approval_nonce
                .clone()
                .expect("allowed preview must issue nonce"),
            decision: DecisionKind::Approved,
            reason: None,
        };

        assert!(
            store
                .consume_and_revalidate(&decision, validate_request)
                .is_ok()
        );
        let replay = store.consume_and_revalidate(&decision, validate_request);
        assert!(matches!(replay, Err(ApprovalFailure::Invalidated { .. })));
    }

    #[test]
    fn expired_ttl_invalidates_without_sleeping() {
        let offset = Arc::new(AtomicI64::new(0));
        let offset_clone = Arc::clone(&offset);
        let base = DateTime::parse_from_rfc3339("2026-12-15T15:00:00Z")
            .expect("valid timestamp")
            .with_timezone(&Utc);
        let store = ApprovalStore::with_clock(
            30,
            Arc::new(move || base + Duration::seconds(offset_clone.load(Ordering::SeqCst))),
        );

        let (_, preview) = store
            .register_preview(sample_request(), build_preview)
            .expect("register should succeed");

        offset.store(31, Ordering::SeqCst);

        let decision = PermissionDecision {
            preview_id: preview.preview_id,
            request_digest: preview.request_digest,
            approval_nonce: preview.approval_nonce.expect("nonce"),
            decision: DecisionKind::Approved,
            reason: None,
        };

        let result = store.consume_and_revalidate(&decision, validate_request);
        assert!(matches!(result, Err(ApprovalFailure::Invalidated { .. })));
    }
}
