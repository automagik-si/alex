//! Cordis Spatial Coeffects (`[requires]`) & Temporal Inverse LIFO Teardown (`[teardown]`).
//!
//! Guarantees:
//! - Transactional attach: if step `k` fails, steps `k-1..0` unwind automatically in strict LIFO
//!   order with zero leaked subscriptions, routes, prompt/tool registrations, or expert splices.
//! - Reactive coeffect reconciliation: losing a required capability cleanly unwinds an `Active`
//!   organ to `Dormant { missing_capabilities }`; restoring all required capabilities re-activates it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::manifest::{
    ExpertSliceSpec, OrganManifest, OrganSubscription, OrganVerificationPolicy,
    verify_organ_directory,
};

/// Runtime lifecycle state of an attached external organ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OrganState {
    Active,
    Dormant { missing_capabilities: Vec<String> },
    Detached,
}

/// Snapshot of versioned capabilities currently available on the host Alex runtime.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoeffectSnapshot {
    pub capabilities: BTreeSet<String>,
}

impl CoeffectSnapshot {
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

/// Cryptographically and structurally verified external organ ready to attach.
#[derive(Debug, Clone)]
pub struct VerifiedOrgan {
    pub manifest: OrganManifest,
    pub root_dir: PathBuf,
    pub manifest_sha256: String,
    pub verified_asset_count: usize,
    pub missing_capabilities: Vec<String>,
    pub active_optional_capabilities: Vec<String>,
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

    /// Execute every registered inverse step in strict LIFO order, continuing even if an
    /// individual inverse returns an error so all remaining resources still unwind cleanly.
    pub fn unwind(&mut self, host: &dyn OrganHost) -> TeardownReceipt {
        let mut executed = Vec::new();
        let mut errors = Vec::new();
        while let Some(step) = self.steps.pop() {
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
            }
        }
        TeardownReceipt {
            organ_id: self.organ_id.clone(),
            steps_executed: executed,
            clean: errors.is_empty(),
            errors,
        }
    }
}

/// Structured audit receipt emitted by `detach` or coeffect-triggered suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownReceipt {
    pub organ_id: String,
    pub steps_executed: Vec<String>,
    pub clean: bool,
    pub errors: Vec<String>,
}

/// Host runtime side-effect hooks implemented by `alex-serve` / test harnesses.
pub trait OrganHost: Send + Sync {
    fn mount_expert_slice(
        &self,
        _organ_id: &str,
        _root: &Path,
        _spec: &ExpertSliceSpec,
    ) -> Result<()> {
        Ok(())
    }
    fn rollback_expert_slice(
        &self,
        _organ_id: &str,
        _adapter: &str,
        _release_dir: &Path,
    ) -> Result<()> {
        Ok(())
    }
    fn register_workflows(&self, _organ_id: &str, _workflows_dir: &Path) -> Result<()> {
        Ok(())
    }
    fn unregister_workflows(&self, _organ_id: &str, _workflows_dir: &Path) -> Result<()> {
        Ok(())
    }
    fn register_prompts_and_tools(
        &self,
        _organ_id: &str,
        _prompts_dir: Option<&Path>,
        _tools_manifest: Option<&Path>,
    ) -> Result<()> {
        Ok(())
    }
    fn unregister_prompts_and_tools(&self, _organ_id: &str) -> Result<()> {
        Ok(())
    }
    fn register_routes(&self, _organ_id: &str, _subscribes: &[OrganSubscription]) -> Result<()> {
        Ok(())
    }
    fn unregister_routes(&self, _organ_id: &str) -> Result<()> {
        Ok(())
    }
    fn bind_subscriptions(&self, _organ_id: &str, _subscribes: &[OrganSubscription]) -> Result<()> {
        Ok(())
    }
    fn unbind_subscriptions(&self, _organ_id: &str, _subscription_ids: &[String]) -> Result<()> {
        Ok(())
    }
}

/// Default pure in-memory/CLI no-op host (used by `alex-organ` CLI registry operations).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopOrganHost;

impl OrganHost for NoopOrganHost {}

/// Live attached organ paired with its transactional LIFO [`TeardownHandle`].
#[derive(Debug, Clone)]
pub struct AttachedOrgan {
    pub verified: VerifiedOrgan,
    pub state: OrganState,
    pub teardown: TeardownHandle,
}

/// Core Cordis Organ Lifecycle contract (RFC 0006 Primitive A).
pub trait OrganLifecycle {
    fn verify(
        &self,
        organ_dir: &Path,
        policy: &OrganVerificationPolicy,
        coeffects: &CoeffectSnapshot,
    ) -> Result<VerifiedOrgan>;

    fn attach(&self, verified: VerifiedOrgan, host: &dyn OrganHost) -> Result<AttachedOrgan>;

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
        let (manifest, root_dir, manifest_sha256, verified_asset_count) =
            verify_organ_directory(organ_dir, policy)?;
        let missing_capabilities = coeffects.missing_for(&manifest);
        let active_optional_capabilities = coeffects.active_optional_for(&manifest);
        Ok(VerifiedOrgan {
            manifest,
            root_dir,
            manifest_sha256,
            verified_asset_count,
            missing_capabilities,
            active_optional_capabilities,
        })
    }

    fn attach(&self, verified: VerifiedOrgan, host: &dyn OrganHost) -> Result<AttachedOrgan> {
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
        let teardown = activate_transactional(&verified, host)?;
        Ok(AttachedOrgan {
            verified,
            state: OrganState::Active,
            teardown,
        })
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
        let missing = snapshot.missing_for(&attached.verified.manifest);
        attached.verified.missing_capabilities = missing.clone();
        attached.verified.active_optional_capabilities =
            snapshot.active_optional_for(&attached.verified.manifest);

        match (&attached.state, missing.is_empty()) {
            (OrganState::Active, false) => {
                // Hard coeffect vanished -> LIFO unwind to Dormant (zero leaked listeners/slices!).
                let receipt = attached.teardown.unwind(host);
                attached.state = OrganState::Dormant {
                    missing_capabilities: missing,
                };
                Ok((attached.state.clone(), Some(receipt)))
            }
            (OrganState::Dormant { .. }, true) => {
                // All required coeffects restored -> transactionally re-activate!
                attached.teardown = activate_transactional(&attached.verified, host)?;
                attached.state = OrganState::Active;
                Ok((OrganState::Active, None))
            }
            (OrganState::Dormant { .. }, false) => {
                attached.state = OrganState::Dormant {
                    missing_capabilities: missing,
                };
                Ok((attached.state.clone(), None))
            }
            (OrganState::Active, true) => Ok((OrganState::Active, None)),
            (OrganState::Detached, _) => Ok((OrganState::Detached, None)),
        }
    }

    fn detach(&self, attached: &mut AttachedOrgan, host: &dyn OrganHost) -> TeardownReceipt {
        let receipt = attached.teardown.unwind(host);
        attached.state = OrganState::Detached;
        receipt
    }
}

/// Transactional 5-stage activation:
/// 0. `expert_slice` (if enabled)
/// 1. `workflows`
/// 2. `prompts_and_tools`
/// 3. `routes`
/// 4. `subscriptions`
///
/// If step `k` fails, steps `k-1..0` automatically unwind in strict LIFO order BEFORE returning `Err`.
fn activate_transactional(
    verified: &VerifiedOrgan,
    host: &dyn OrganHost,
) -> Result<TeardownHandle> {
    let organ_id = verified.manifest.organ.id.as_str();
    let mut handle = TeardownHandle::new(organ_id);

    // Step 0: Optional NVFP4 MoE expert slice (maps 1:1 to `alex-expert`).
    if let Some(es) = &verified.manifest.provides.expert_slice
        && es.enabled
    {
        if let Err(err) = host.mount_expert_slice(organ_id, &verified.root_dir, es) {
            let _ = handle.unwind(host);
            return Err(err);
        }
        if verified.manifest.teardown.rollback_expert_on_detach {
            handle.push(TeardownStep::RollbackExpertSplice {
                organ_id: organ_id.into(),
                adapter: es.adapter.clone(),
                release_dir: verified.root_dir.join(&es.release_dir),
            });
        }
    }

    // Step 1: Workflows.
    let workflows_dir = verified.root_dir.join(&verified.manifest.provides.workflows_dir);
    if let Err(err) = host.register_workflows(organ_id, &workflows_dir) {
        let _ = handle.unwind(host);
        return Err(err);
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
    ) {
        let _ = handle.unwind(host);
        return Err(err);
    }
    handle.push(TeardownStep::UnregisterPromptsAndTools {
        organ_id: organ_id.into(),
    });

    // Step 3: Routes.
    if let Err(err) = host.register_routes(organ_id, &verified.manifest.subscribes) {
        let _ = handle.unwind(host);
        return Err(err);
    }
    handle.push(TeardownStep::UnregisterRoutes {
        organ_id: organ_id.into(),
    });

    // Step 4: Stimulus Bus topic subscriptions.
    if let Err(err) = host.bind_subscriptions(organ_id, &verified.manifest.subscribes) {
        let _ = handle.unwind(host);
        return Err(err);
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
