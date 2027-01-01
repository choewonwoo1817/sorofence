use super::*;
use crate::audit::advance_audit_chain;
use crate::defense::is_agent_quarantined;
use crate::policy::{agent_can_receive_delegation, has_revoked_ancestor, lineage_denied};
use crate::storage::{bump_instance, bump_persistent, is_canary_cap, load_paused, require_owner};

#[contractimpl]
impl OrbitGuardPolicy {
    /// Explicitly authorize a capability for A2A sub-delegation up to `max_depth`. Owner only.
    ///
    /// Fail-safe default: capabilities are non-delegatable (`max_depth = 0`) unless
    /// the owner explicitly enables delegation on the capability.
    pub fn enable_delegation(
        env: Env,
        cap_id: BytesN<32>,
        max_depth: u32,
    ) -> Result<DelegationMeta, Error> {
        require_owner(&env);
        if max_depth > MAX_DELEGATION_DEPTH {
            return Err(Error::DelegationDepthExceeded);
        }
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Capability(cap_id.clone()))
        {
            return Err(Error::CapabilityNotFound);
        }
        if is_canary_cap(&env, &cap_id) {
            return Err(Error::CanaryDelegationForbidden);
        }
        let key = DataKey::DelegationMeta(cap_id.clone());
        let meta = match env
            .storage()
            .persistent()
            .get::<DataKey, DelegationMeta>(&key)
        {
            Some(mut existing) => {
                if max_depth < existing.depth {
                    return Err(Error::DelegationDepthExceeded);
                }
                existing.max_depth = max_depth;
                existing
            }
            None => DelegationMeta {
                parent_cap_id: None,
                depth: 0,
                max_depth,
                delegated_amount: 0,
            },
        };
        env.storage().persistent().set(&key, &meta);
        bump_persistent(&env, &key);
        bump_instance(&env);

        CapabilityDelegationEnabled { cap_id, max_depth }.publish(&env);
        Ok(meta)
    }

    /// Sub-delegate a strictly attenuated child capability from a parent agent to a
    /// sub-agent on-chain, without requiring the human owner to re-sign.
    ///
    /// Conservation & attenuation invariants enforced atomically on-chain:
    /// - `parent.agent` (loaded from storage) must authorize the delegation
    /// - `child_max_amount <= parent.max_amount` and is **deducted** from `parent.max_amount`
    ///   (zero authority inflation: sum of parent remaining + all children <= original grant)
    /// - `child_expiry_ledger <= parent.expiry_ledger` (cannot outlive parent)
    /// - `child.merchant == parent.merchant` and `child.token == parent.token`
    /// - `depth < max_depth <= MAX_DELEGATION_DEPTH` and `sub_agent != parent.agent`
    /// - revoking the parent cascades instantly to all unspent children
    #[allow(clippy::too_many_arguments)]
    pub fn delegate_capability(
        env: Env,
        parent_cap_id: BytesN<32>,
        child_cap_id: BytesN<32>,
        sub_agent: Address,
        child_max_amount: i128,
        child_expiry_ledger: u32,
        child_intent_hash: BytesN<32>,
    ) -> Result<Capability, Error> {
        let parent_key = DataKey::Capability(parent_cap_id.clone());
        let mut parent: Capability = env
            .storage()
            .persistent()
            .get(&parent_key)
            .ok_or(Error::CapabilityNotFound)?;
        parent.agent.require_auth();

        if is_canary_cap(&env, &parent_cap_id) {
            return Err(Error::CanaryDelegationForbidden);
        }
        let parent_policy: Policy = env
            .storage()
            .persistent()
            .get(&DataKey::Policy(parent.agent.clone()))
            .ok_or(Error::DelegationNotAllowed)?;
        let now = env.ledger().timestamp();
        if load_paused(&env)
            || !parent_policy.active
            || (parent_policy.expires_at != 0 && now > parent_policy.expires_at)
            || !parent.active
            || env
                .storage()
                .persistent()
                .has(&DataKey::Nullifier(parent_cap_id.clone()))
            || env.ledger().sequence() > parent.expiry_ledger
            || is_agent_quarantined(&env, &parent.agent)
            || has_revoked_ancestor(&env, &parent_cap_id)
        {
            return Err(Error::DelegationNotAllowed);
        }

        let parent_meta_key = DataKey::DelegationMeta(parent_cap_id.clone());
        let mut parent_meta: DelegationMeta = env
            .storage()
            .persistent()
            .get(&parent_meta_key)
            .ok_or(Error::DelegationNotAllowed)?;
        if parent_meta.depth >= parent_meta.max_depth || parent_meta.depth >= MAX_DELEGATION_DEPTH {
            return Err(Error::DelegationDepthExceeded);
        }
        if sub_agent == parent.agent {
            return Err(Error::SelfDelegationNotAllowed);
        }
        if lineage_denied(&env, &parent_cap_id, Some(&sub_agent)) {
            return Err(Error::SelfDelegationNotAllowed);
        }
        if !agent_can_receive_delegation(&env, &sub_agent) {
            return Err(Error::DelegationNotAllowed);
        }
        if child_max_amount <= 0 || child_expiry_ledger <= env.ledger().sequence() {
            return Err(Error::InvalidCapability);
        }
        if child_max_amount > parent.max_amount || child_expiry_ledger > parent.expiry_ledger {
            return Err(Error::DelegationExceedsParent);
        }

        let child_key = DataKey::Capability(child_cap_id.clone());
        if env.storage().persistent().has(&child_key)
            || env
                .storage()
                .persistent()
                .has(&DataKey::Nullifier(child_cap_id.clone()))
        {
            return Err(Error::CapabilityAlreadyExists);
        }

        // Conservation of authority: carve child_max_amount out of parent.max_amount
        // before minting the child capability.
        parent.max_amount = parent
            .max_amount
            .checked_sub(child_max_amount)
            .ok_or(Error::Overflow)?;
        parent_meta.delegated_amount = parent_meta
            .delegated_amount
            .checked_add(child_max_amount)
            .ok_or(Error::Overflow)?;
        env.storage().persistent().set(&parent_key, &parent);
        env.storage()
            .persistent()
            .set(&parent_meta_key, &parent_meta);
        bump_persistent(&env, &parent_key);
        bump_persistent(&env, &parent_meta_key);

        let child_depth = parent_meta.depth.saturating_add(1);
        let child = Capability {
            agent: sub_agent.clone(),
            merchant: parent.merchant.clone(),
            token: parent.token.clone(),
            max_amount: child_max_amount,
            expiry_ledger: child_expiry_ledger,
            intent_hash: child_intent_hash.clone(),
            active: true,
        };
        let child_meta = DelegationMeta {
            parent_cap_id: Some(parent_cap_id.clone()),
            depth: child_depth,
            max_depth: parent_meta.max_depth,
            delegated_amount: 0,
        };
        let child_meta_key = DataKey::DelegationMeta(child_cap_id.clone());
        env.storage().persistent().set(&child_key, &child);
        env.storage().persistent().set(&child_meta_key, &child_meta);
        bump_persistent(&env, &child_key);
        bump_persistent(&env, &child_meta_key);
        bump_instance(&env);

        advance_audit_chain(
            &env,
            AUDIT_KIND_CAPABILITY_DELEGATED,
            DenyReason::None,
            child_max_amount,
            &child_cap_id,
            &sub_agent,
            &parent.merchant,
        )?;

        CapabilityDelegated {
            parent_cap_id,
            child_cap_id,
            parent_agent: parent.agent,
            sub_agent,
            merchant: parent.merchant,
            child_max_amount,
            parent_remaining_amount: parent.max_amount,
            child_expiry_ledger,
            depth: child_depth,
            child_intent_hash,
        }
        .publish(&env);
        Ok(child)
    }
}
