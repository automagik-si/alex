//! Cordis Spatial Coeffects (`[requires]`) & Temporal Inverse LIFO Teardown (`[teardown]`).
//!
//! Guarantees:
//! - Encapsulated `VerifiedOrgan`: fields are private and constructible ONLY via
//!   `OrganManager::verify` (so callers cannot forge or mutate unverified organs).
//! - Immutable asset snapshots passed directly to `OrganHost` (zero post-verify path TOCTOU).
//! - Transactional attach: always registers `RollbackExpertSplice` when an expert slice is
//!   mounted so failed attach step `k` and coeffect-loss suspension ALWAYS unwind it;
//!   `rollback_expert_on_detach = false` applies strictly to explicit `detach()`.
//! - Failed inverse retention: failed teardown steps stay on `TeardownHandle` for retry, and
//!   reactivation is gated fail-closed on clean teardown (zero duplicate resource registration).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::manifest::{
    ExpertSliceSpec, OrganManifest, OrganSubscription, OrganVerificationPolicy,
    VerifiedAssetSnapshot, verify_organ_directory,
};

fn default_true() -> bool {
    true
}

/// Runtime / registry lifecycle state of an external organ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OrganState {
    /// Verified and persisted in offline CLI registry (no live daemon host registered yet).
    Registered,
    /// Live host registered all resources and subscriptions cleanly.
    Active,
    /// Hard coeffect missing -> cleanly unwound (zero active host resources); ready to reactivate.
    Dormant { missing_capabilities: Vec<String> },
    /// Partial teardown failed during suspension or failed activation -> remaining inverses
    /// retained on `TeardownHandle`; reactivation is refused until pending teardown completes.
    TeardownPending {
        missing_capabilities: Vec<String>,
        pending_steps: usize,
    },
    /// Partial teardown failed during explicit `detach()` -> remaining inverses retained on
    /// `TeardownHandle`; retries transition ONLY to `Detached` (NEVER reactivated).
    /// `force_full_rollback` defaults conservatively to `true` for backward-compatible v1
    /// registry deserialization, preserving mandatory expert-rollback safety.
    DetachingPending {
        pending_steps: usize,
        #[serde(default = "default_true")]
        force_full_rollback: bool,
    },
    /// Fully detached and removed from host/registry.
    Detached,
}

/// Snapshot of versioned capabilities currently available on the host Alex runtime.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoeffectSnapshot {
    pub capabilities: BTreeSet<String>,
}

impl CoeffectSnapshot {
    #[allow(clippy::should_implement_trait)]
    pub fn from_iter<I, S>(caps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            capabilities: caps.into_iter().map(Into::into).collect(),
        }
    }

    pub fn missing_for(&self, manifest: &OrganManifest) -> Vec<String> {
        manifest
            .requires
            .capabilities
            .iter()
            .filter(|cap| !self.capabilities.contains(cap.as_str()))
            .cloned()
            .collect()
    }

    pub fn active_optional_for(&self, manifest: &OrganManifest) -> Vec<String> {
        manifest
            .requires
            .optional_capabilities
            .iter()
            .filter(|cap| self.capabilities.contains(cap.as_str()))
            .cloned()
            .collect()
    }
}

/// Cryptographically and structurally verified external organ.
///
/// All fields are strictly private so library callers can construct a `VerifiedOrgan` ONLY
/// through [`OrganManager::verify`] and can never mutate verified state prior to `attach`.
#[derive(Debug, Clone)]
pub struct VerifiedOrgan {
    manifest: OrganManifest,
    root_dir: PathBuf,
    manifest_sha256: String,
    assets: VerifiedAssetSnapshot,
    missing_capabilities: Vec<String>,
    active_optional_capabilities: Vec<String>,
}

impl VerifiedOrgan {
    pub fn manifest(&self) -> &OrganManifest {
        &self.manifest
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    pub fn verified_assets(&self) -> &VerifiedAssetSnapshot {
        &self.assets
    }

    pub fn verified_asset_count(&self) -> usize {
        self.assets.len()
    }

    pub fn missing_capabilities(&self) -> &[String] {
        &self.missing_capabilities
    }

    pub fn active_optional_capabilities(&self) -> &[String] {
        &self.active_optional_capabilities
    }
}

/// Concrete Temporal Inverse step pushed during attach and popped strictly LIFO on unwind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TeardownStep {
    RollbackExpertSplice {
        organ_id: String,
        adapter: String,
        release_dir: PathBuf,
    },
    UnregisterWorkflows {
        organ_id: String,
        workflows_dir: PathBuf,
    },
    UnregisterPromptsAndTools {
        organ_id: String,
    },
    UnregisterRoutes {
        organ_id: String,
    },
    UnbindSubscriptions {
        organ_id: String,
        subscription_ids: Vec<String>,
    },
}

/// Transactional LIFO rollback handle (`steps` are popped from the back during `unwind`).
/// Any inverse step that fails is RETAINED on `steps` for safe retry rather than discarded.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownHandle {
    pub organ_id: String,
    pub steps: Vec<TeardownStep>,
}

impl TeardownHandle {
    pub fn new(organ_id: impl Into<String>) -> Self {
        Self {
            organ_id: organ_id.into(),
            steps: Vec::new(),
        }
    }

    pub fn push(&mut self, step: TeardownStep) {
        self.steps.push(step);
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Unwind EVERY registered step in strict LIFO order (used on failed attach and coeffect
    /// suspension — ALWAYS rolls back mounted expert slices). Failed steps are retained on
    /// `self.steps` in their original LIFO order for retry!
    pub(crate) fn unwind_all(&mut self, host: &dyn OrganHost) -> TeardownReceipt {
        self.unwind_internal(host, false)
    }

    /// Unwind for explicit `detach()`, honoring `rollback_expert_on_detach`.
    pub(crate) fn unwind_for_detach(
        &mut self,
        host: &dyn OrganHost,
        rollback_expert_on_detach: bool,
    ) -> TeardownReceipt {
        self.unwind_internal(host, !rollback_expert_on_detach)
    }

    fn unwind_internal(&mut self, host: &dyn OrganHost, skip_expert_rollback: bool) -> TeardownReceipt {
        let mut executed = Vec::new();
        let mut errors = Vec::new();
        let mut retained_rev: Vec<TeardownStep> = Vec::new();

        while let Some(step) = self.steps.pop() {
            if skip_expert_rollback && matches!(step, TeardownStep::RollbackExpertSplice { .. }) {
                continue;
            }
            let label = match &step {
                TeardownStep::UnbindSubscriptions { .. } => "unbind_subscriptions",
                TeardownStep::UnregisterRoutes { .. } => "unregister_routes",
                TeardownStep::UnregisterPromptsAndTools { .. } => "unregister_prompts_and_tools",
                TeardownStep::UnregisterWorkflows { .. } => "unregister_workflows",
                TeardownStep::RollbackExpertSplice { .. } => "rollback_expert_slice",
            };
            let res = match &step {
                TeardownStep::UnbindSubscriptions {
                    organ_id,
                    subscription_ids,
                } => host.unbind_subscriptions(organ_id, subscription_ids),
                TeardownStep::UnregisterRoutes { organ_id } => host.unregister_routes(organ_id),
                TeardownStep::UnregisterPromptsAndTools { organ_id } => {
                    host.unregister_prompts_and_tools(organ_id)
                }
                TeardownStep::UnregisterWorkflows {
                    organ_id,
                    workflows_dir,
                } => host.unregister_workflows(organ_id, workflows_dir),
                TeardownStep::RollbackExpertSplice {
                    organ_id,
                    adapter,
                    release_dir,
                } => host.rollback_expert_slice(organ_id, adapter, release_dir),
            };
            executed.push(label.to_string());
            if let Err(err) = res {
                errors.push(format!("{label}: {err:#}"));
                // Retain failed inverse so a subsequent retry can finish cleanup cleanly!
                retained_rev.push(step);
            }
        }
        // Restore retained failed steps in original stack order (so next pop retries LIFO).
        retained_rev.reverse();
        self.steps = retained_rev;

        TeardownReceipt {
            organ_id: self.organ_id.clone(),
            steps_executed: executed,
            remaining_steps: self.steps.len(),
            clean: errors.is_empty() && self.steps.is_empty(),
            errors,
        }
    }
}

/// Structured audit receipt emitted by `detach` or coeffect-triggered suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownReceipt {
    pub organ_id: String,
    pub steps_executed: Vec<String>,
    pub remaining_steps: usize,
    pub clean: bool,
    pub errors: Vec<String>,
}

/// Host runtime side-effect hooks implemented by live runtimes (`alex-serve`, `StimulusBusHost`,
/// or test harnesses). Receives immutable [`VerifiedAssetSnapshot`] so implementations never
/// need to reopen mutable filesystem paths after verification.
///
/// **Contract:**
/// - Every hook is required (no silent `Ok(())` no-op defaults) so a host cannot omit subscription
///   binding or expert mounting while reporting `OrganState::Active`.
/// - Every forward hook (`mount_*`, `register_*`, `bind_*`) MUST be atomic on error: if it returns
///   `Err`, it must leave host state unchanged (undoing any partial internal work before returning).
pub trait OrganHost: Send + Sync {
    fn mount_expert_slice(
        &self,
        organ_id: &str,
        spec: &ExpertSliceSpec,
        assets: &VerifiedAssetSnapshot,
    ) -> Result<()>;
    fn rollback_expert_slice(
        &self,
        organ_id: &str,
        adapter: &str,
        release_dir: &Path,
    ) -> Result<()>;
    fn register_workflows(
        &self,
        organ_id: &str,
        workflows_dir: &Path,
        assets: &VerifiedAssetSnapshot,
    ) -> Result<()>;
    fn unregister_workflows(&self, organ_id: &str, workflows_dir: &Path) -> Result<()>;
    fn register_prompts_and_tools(
        &self,
        organ_id: &str,
        prompts_dir: Option<&Path>,
        tools_manifest: Option<&Path>,
        assets: &VerifiedAssetSnapshot,
    ) -> Result<()>;
    fn unregister_prompts_and_tools(&self, organ_id: &str) -> Result<()>;
    fn register_routes(&self, organ_id: &str, subscribes: &[OrganSubscription]) -> Result<()>;
    fn unregister_routes(&self, organ_id: &str) -> Result<()>;
    fn bind_subscriptions(&self, organ_id: &str, subscribes: &[OrganSubscription]) -> Result<()>;
    fn unbind_subscriptions(&self, organ_id: &str, subscription_ids: &[String]) -> Result<()>;
}

/// Live single-owner attached organ paired with its transactional LIFO [`TeardownHandle`].
///
/// Intentionally NOT `Clone` so every live attachment has strictly one teardown owner (preventing
/// duplicate unwind or post-detach reactivation through a stale handle copy).
#[derive(Debug)]
pub struct AttachedOrgan {
    verified: VerifiedOrgan,
    state: OrganState,
    teardown: TeardownHandle,
}

impl AttachedOrgan {
    pub fn verified(&self) -> &VerifiedOrgan {
        &self.verified
    }

    pub fn state(&self) -> &OrganState {
        &self.state
    }

    /// Read-only view of pending LIFO teardown steps (executable teardown authority stays
    /// strictly single-owner inside [`AttachedOrgan`]).
    pub fn pending_teardown_steps(&self) -> &[TeardownStep] {
        &self.teardown.steps
    }
}

/// Non-lossy error returned by [`OrganLifecycle::attach`].
///
/// If activation fails AND its LIFO rollback cleanly unwound all prior stages, `pending_cleanup`
/// is `None`. If any inverse step failed during rollback, `pending_cleanup` contains the live
/// single-owner [`AttachedOrgan`] in [`OrganState::TeardownPending`] so callers can retry cleanup
/// cleanly without losing teardown authority.
///
/// Custom `Debug` omits verified asset contents so logging errors never discloses payload bytes.
pub struct AttachError {
    pub error: anyhow::Error,
    pub pending_cleanup: Option<AttachedOrgan>,
}

impl std::fmt::Debug for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachError")
            .field("error", &self.error)
            .field(
                "pending_cleanup_steps",
                &self
                    .pending_cleanup
                    .as_ref()
                    .map(|a| a.pending_teardown_steps().len()),
            )
            .finish()
    }
}

impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.error)
    }
}

impl std::error::Error for AttachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

/// Core Cordis Organ Lifecycle contract (RFC 0006 Primitive A).
pub trait OrganLifecycle {
    fn verify(
        &self,
        organ_dir: &Path,
        policy: &OrganVerificationPolicy,
        coeffects: &CoeffectSnapshot,
    ) -> Result<VerifiedOrgan>;

    /// Transactionally attach a verified organ. On failure, returns [`AttachError`] preserving
    /// `pending_cleanup: Some(AttachedOrgan)` in [`OrganState::TeardownPending`] whenever any LIFO
    /// rollback inverse failed.
    #[allow(clippy::result_large_err)]
    fn attach(
        &self,
        verified: VerifiedOrgan,
        host: &dyn OrganHost,
    ) -> std::result::Result<AttachedOrgan, AttachError>;

    fn on_coeffect_change(
        &self,
        attached: &mut AttachedOrgan,
        snapshot: &CoeffectSnapshot,
        host: &dyn OrganHost,
    ) -> Result<(OrganState, Option<TeardownReceipt>)>;

    fn detach(&self, attached: &mut AttachedOrgan, host: &dyn OrganHost) -> TeardownReceipt;
}

/// Default transactional [`OrganLifecycle`] manager.
#[derive(Debug, Default, Clone, Copy)]
pub struct OrganManager;

impl OrganLifecycle for OrganManager {
    fn verify(
        &self,
        organ_dir: &Path,
        policy: &OrganVerificationPolicy,
        coeffects: &CoeffectSnapshot,
    ) -> Result<VerifiedOrgan> {
        let (manifest, root_dir, manifest_sha256, assets) =
            verify_organ_directory(organ_dir, policy)?;
        let missing_capabilities = coeffects.missing_for(&manifest);
        let active_optional_capabilities = coeffects.active_optional_for(&manifest);
        Ok(VerifiedOrgan {
            manifest,
            root_dir,
            manifest_sha256,
            assets,
            missing_capabilities,
            active_optional_capabilities,
        })
    }

    fn attach(
        &self,
        verified: VerifiedOrgan,
        host: &dyn OrganHost,
    ) -> std::result::Result<AttachedOrgan, AttachError> {
        let organ_id = verified.manifest.organ.id.clone();
        if !verified.missing_capabilities.is_empty() {
            let missing = verified.missing_capabilities.clone();
            return Ok(AttachedOrgan {
                verified,
                state: OrganState::Dormant {
                    missing_capabilities: missing,
                },
                teardown: TeardownHandle::new(organ_id),
            });
        }
        match activate_transactional(&verified, host) {
            Ok(teardown) => Ok(AttachedOrgan {
                verified,
                state: OrganState::Active,
                teardown,
            }),
            Err((error, dirty)) => {
                let pending_cleanup = if dirty.is_empty() {
                    None
                } else {
                    let pending_steps = dirty.steps.len();
                    Some(AttachedOrgan {
                        verified,
                        state: OrganState::TeardownPending {
                            missing_capabilities: Vec::new(),
                            pending_steps,
                        },
                        teardown: dirty,
                    })
                };
                Err(AttachError {
                    error,
                    pending_cleanup,
                })
            }
        }
    }

    fn on_coeffect_change(
        &self,
        attached: &mut AttachedOrgan,
        snapshot: &CoeffectSnapshot,
        host: &dyn OrganHost,
    ) -> Result<(OrganState, Option<TeardownReceipt>)> {
        if matches!(attached.state, OrganState::Detached) {
            return Ok((OrganState::Detached, None));
        }
        // Preserve explicit-detach terminal intent AND mandatory expert-rollback obligation across
        // retries: NEVER reactivate an organ whose caller requested `detach()`!
        if let OrganState::DetachingPending {
            force_full_rollback,
            ..
        } = attached.state
        {
            let receipt = attached
                .teardown
                .unwind_for_detach(host, force_full_rollback);
            if receipt.clean {
                attached.state = OrganState::Detached;
            } else {
                attached.state = OrganState::DetachingPending {
                    pending_steps: receipt.remaining_steps,
                    force_full_rollback,
                };
            }
            return Ok((attached.state.clone(), Some(receipt)));
        }
        let missing = snapshot.missing_for(&attached.verified.manifest);
        attached.verified.missing_capabilities = missing.clone();
        attached.verified.active_optional_capabilities =
            snapshot.active_optional_for(&attached.verified.manifest);

        match (&attached.state, missing.is_empty()) {
            (OrganState::Active, false) => {
                // Hard coeffect vanished -> LIFO unwind (ALWAYS including expert splice!).
                let receipt = attached.teardown.unwind_all(host);
                if receipt.clean {
                    attached.state = OrganState::Dormant {
                        missing_capabilities: missing,
                    };
                } else {
                    attached.state = OrganState::TeardownPending {
                        missing_capabilities: missing,
                        pending_steps: receipt.remaining_steps,
                    };
                }
                Ok((attached.state.clone(), Some(receipt)))
            }
            (OrganState::TeardownPending { .. }, false) => {
                // Retry remaining teardown steps while still missing coeffects.
                let receipt = attached.teardown.unwind_all(host);
                if receipt.clean {
                    attached.state = OrganState::Dormant {
                        missing_capabilities: missing,
                    };
                } else {
                    attached.state = OrganState::TeardownPending {
                        missing_capabilities: missing,
                        pending_steps: receipt.remaining_steps,
                    };
                }
                Ok((attached.state.clone(), Some(receipt)))
            }
            (OrganState::TeardownPending { .. }, true) => {
                // Gate reactivation fail-closed on clean teardown so surviving resources are NEVER
                // registered twice!
                let receipt = attached.teardown.unwind_all(host);
                if !receipt.clean {
                    attached.state = OrganState::TeardownPending {
                        missing_capabilities: Vec::new(),
                        pending_steps: receipt.remaining_steps,
                    };
                    bail!(
                        "refusing to reactivate organ `{}` while {} teardown step(s) remain dirty: {:?}",
                        attached.verified.manifest.organ.id,
                        receipt.remaining_steps,
                        receipt.errors
                    );
                }
                match activate_transactional(&attached.verified, host) {
                    Ok(teardown) => {
                        attached.teardown = teardown;
                        attached.state = OrganState::Active;
                        Ok((OrganState::Active, Some(receipt)))
                    }
                    Err((err, dirty)) => {
                        if !dirty.is_empty() {
                            let pending_steps = dirty.steps.len();
                            attached.teardown = dirty;
                            attached.state = OrganState::TeardownPending {
                                missing_capabilities: Vec::new(),
                                pending_steps,
                            };
                        } else {
                            attached.teardown = dirty;
                            attached.state = OrganState::Dormant {
                                missing_capabilities: Vec::new(),
                            };
                        }
                        Err(err)
                    }
                }
            }
            (OrganState::Dormant { .. } | OrganState::Registered, true) => {
                if !attached.teardown.is_empty() {
                    bail!(
                        "internal invariant violation: organ `{}` has {} pending teardown step(s) before activation",
                        attached.verified.manifest.organ.id,
                        attached.teardown.steps.len()
                    );
                }
                match activate_transactional(&attached.verified, host) {
                    Ok(teardown) => {
                        attached.teardown = teardown;
                        attached.state = OrganState::Active;
                        Ok((OrganState::Active, None))
                    }
                    Err((err, dirty)) => {
                        if !dirty.is_empty() {
                            let pending_steps = dirty.steps.len();
                            attached.teardown = dirty;
                            attached.state = OrganState::TeardownPending {
                                missing_capabilities: Vec::new(),
                                pending_steps,
                            };
                        } else {
                            attached.teardown = dirty;
                            attached.state = OrganState::Dormant {
                                missing_capabilities: Vec::new(),
                            };
                        }
                        Err(err)
                    }
                }
            }
            (OrganState::Dormant { .. } | OrganState::Registered, false) => {
                attached.state = OrganState::Dormant {
                    missing_capabilities: missing,
                };
                Ok((attached.state.clone(), None))
            }
            (OrganState::Active, true) => Ok((OrganState::Active, None)),
            (OrganState::DetachingPending { .. } | OrganState::Detached, _) => {
                unreachable!("handled above")
            }
        }
    }

    fn detach(&self, attached: &mut AttachedOrgan, host: &dyn OrganHost) -> TeardownReceipt {
        if matches!(attached.state, OrganState::Detached) {
            return TeardownReceipt {
                organ_id: attached.verified.manifest.organ.id.clone(),
                steps_executed: Vec::new(),
                remaining_steps: 0,
                clean: true,
                errors: Vec::new(),
            };
        }
        // Pending steps in `TeardownPending` originated from failed activation or coeffect
        // suspension, so expert-slice rollback stays MANDATORY even if `rollback_expert_on_detach`
        // is false!
        let force_full_rollback = match attached.state {
            OrganState::TeardownPending { .. } => true,
            OrganState::DetachingPending {
                force_full_rollback,
                ..
            } => force_full_rollback,
            _ => attached.verified.manifest.teardown.rollback_expert_on_detach,
        };
        let receipt = attached
            .teardown
            .unwind_for_detach(host, force_full_rollback);
        if receipt.clean {
            attached.state = OrganState::Detached;
        } else {
            attached.state = OrganState::DetachingPending {
                pending_steps: receipt.remaining_steps,
                force_full_rollback,
            };
        }
        receipt
    }
}

/// Transactional 5-stage activation:
/// 0. `expert_slice` (if enabled — ALWAYS pushes rollback inverse for failure/suspension safety!)
/// 1. `workflows`
/// 2. `prompts_and_tools`
/// 3. `routes`
/// 4. `subscriptions`
///
/// If step `k` fails, steps `k-1..0` automatically unwind in strict LIFO order BEFORE returning
/// `Err((err, handle))`. If any inverse step fails during rollback, `handle` retains the exact
/// remaining dirty steps so callers can persist them in [`OrganState::TeardownPending`].
fn activate_transactional(
    verified: &VerifiedOrgan,
    host: &dyn OrganHost,
) -> std::result::Result<TeardownHandle, (anyhow::Error, TeardownHandle)> {
    let organ_id = verified.manifest.organ.id.as_str();
    let mut handle = TeardownHandle::new(organ_id);

    let fail_with_rollback =
        |mut h: TeardownHandle, err: anyhow::Error| -> (anyhow::Error, TeardownHandle) {
            let receipt = h.unwind_all(host);
            let out_err = if receipt.clean {
                err
            } else {
                anyhow::anyhow!(
                    "{err:#}; additionally {} LIFO rollback step(s) failed: {:?}",
                    receipt.remaining_steps,
                    receipt.errors
                )
            };
            (out_err, h)
        };

    // Step 0: Optional NVFP4 MoE expert slice (maps 1:1 to `alex-expert`).
    // ALWAYS register `RollbackExpertSplice` here so failed attach or suspension unwinds it!
    // (`rollback_expert_on_detach == false` is applied ONLY during explicit `detach()`.)
    if let Some(es) = &verified.manifest.provides.expert_slice
        && es.enabled
    {
        if let Err(err) = host.mount_expert_slice(organ_id, es, &verified.assets) {
            return Err(fail_with_rollback(handle, err));
        }
        handle.push(TeardownStep::RollbackExpertSplice {
            organ_id: organ_id.into(),
            adapter: es.adapter.clone(),
            release_dir: verified.root_dir.join(&es.release_dir),
        });
    }

    // Step 1: Workflows.
    let workflows_dir = verified.root_dir.join(&verified.manifest.provides.workflows_dir);
    if let Err(err) = host.register_workflows(organ_id, &workflows_dir, &verified.assets) {
        return Err(fail_with_rollback(handle, err));
    }
    handle.push(TeardownStep::UnregisterWorkflows {
        organ_id: organ_id.into(),
        workflows_dir,
    });

    // Step 2: Prompts & JS tools.
    let prompts_dir = verified
        .manifest
        .provides
        .prompts_dir
        .as_deref()
        .map(|p| verified.root_dir.join(p));
    let tools_manifest = verified
        .manifest
        .provides
        .tools_manifest
        .as_deref()
        .map(|p| verified.root_dir.join(p));
    if let Err(err) = host.register_prompts_and_tools(
        organ_id,
        prompts_dir.as_deref(),
        tools_manifest.as_deref(),
        &verified.assets,
    ) {
        return Err(fail_with_rollback(handle, err));
    }
    handle.push(TeardownStep::UnregisterPromptsAndTools {
        organ_id: organ_id.into(),
    });

    // Step 3: Routes.
    if let Err(err) = host.register_routes(organ_id, &verified.manifest.subscribes) {
        return Err(fail_with_rollback(handle, err));
    }
    handle.push(TeardownStep::UnregisterRoutes {
        organ_id: organ_id.into(),
    });

    // Step 4: Stimulus Bus topic subscriptions.
    if let Err(err) = host.bind_subscriptions(organ_id, &verified.manifest.subscribes) {
        return Err(fail_with_rollback(handle, err));
    }
    let sub_ids = verified
        .manifest
        .subscribes
        .iter()
        .map(|s| s.id.clone())
        .collect();
    handle.push(TeardownStep::UnbindSubscriptions {
        organ_id: organ_id.into(),
        subscription_ids: sub_ids,
    });

    Ok(handle)
}
