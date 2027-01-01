use super::*;
use crate::audit::advance_audit_chain;
use crate::defense::load_circuit_breaker;
use crate::storage::{bump_grant, bump_instance, bump_persistent, load_token, require_owner};

#[contractimpl]
impl OrbitGuardPolicy {
    /// Register a single-use, intent-bound capability. Owner only.
    ///
    /// Validates `max_amount > 0`, `expiry_ledger > current ledger`, `token ==
    /// vault token` and a fresh `cap_id`. Returns the stored capability and
    /// publishes a [`CapabilityRegistered`] event.
    #[allow(clippy::too_many_arguments)]
    pub fn register_capability(
        env: Env,
        cap_id: BytesN<32>,
        agent: Address,
        merchant: Address,
        token: Address,
        max_amount: i128,
        expiry_ledger: u32,
        intent_hash: BytesN<32>,
    ) -> Result<Capability, Error> {
        require_owner(&env);
        if max_amount <= 0 {
            return Err(Error::InvalidCapability);
        }
        if expiry_ledger <= env.ledger().sequence() {
            return Err(Error::InvalidCapability);
        }
        if token != load_token(&env) {
            return Err(Error::InvalidCapability);
        }
        let key = DataKey::Capability(cap_id.clone());
        if env.storage().persistent().has(&key)
            || env
                .storage()
                .persistent()
                .has(&DataKey::Nullifier(cap_id.clone()))
        {
            return Err(Error::CapabilityAlreadyExists);
        }
        let capability = Capability {
            agent: agent.clone(),
            merchant: merchant.clone(),
            token,
            max_amount,
            expiry_ledger,
            intent_hash: intent_hash.clone(),
            active: true,
        };
        env.storage().persistent().set(&key, &capability);
        bump_grant(&env, &key, expiry_ledger);
        bump_instance(&env);

        CapabilityRegistered {
            cap_id,
            agent,
            merchant,
            max_amount,
            expiry_ledger,
            intent_hash,
        }
        .publish(&env);
        Ok(capability)
    }

    /// Register a decoy **canary capability** (honeypot trap) for `agent`. Owner only.
    ///
    /// Benign agents following their authorized task never touch a canary `cap_id`.
    /// A committed `CanaryTriggered` denial moves no tokens and quarantines the
    /// agent regardless of the circuit-breaker threshold. The audit record
    /// documents the attempted use. It cannot establish the underlying cause.
    #[allow(clippy::too_many_arguments)]
    pub fn register_canary_capability(
        env: Env,
        cap_id: BytesN<32>,
        agent: Address,
        merchant: Address,
        token: Address,
        max_amount: i128,
        expiry_ledger: u32,
        intent_hash: BytesN<32>,
    ) -> Result<Capability, Error> {
        require_owner(&env);
        if max_amount <= 0 {
            return Err(Error::InvalidCapability);
        }
        if expiry_ledger <= env.ledger().sequence() {
            return Err(Error::InvalidCapability);
        }
        if token != load_token(&env) {
            return Err(Error::InvalidCapability);
        }
        let key = DataKey::Capability(cap_id.clone());
        if env.storage().persistent().has(&key)
            || env
                .storage()
                .persistent()
                .has(&DataKey::Nullifier(cap_id.clone()))
        {
            return Err(Error::CapabilityAlreadyExists);
        }
        let capability = Capability {
            agent: agent.clone(),
            merchant: merchant.clone(),
            token,
            max_amount,
            expiry_ledger,
            intent_hash: intent_hash.clone(),
            active: true,
        };
        let canary_key = DataKey::Canary(cap_id.clone());
        let canary_meta = CanaryMeta {
            agent: agent.clone(),
            triggered: false,
            triggered_at: 0,
            triggered_ledger: 0,
        };
        env.storage().persistent().set(&key, &capability);
        env.storage().persistent().set(&canary_key, &canary_meta);
        bump_persistent(&env, &key);
        bump_persistent(&env, &canary_key);
        bump_instance(&env);

        CanaryCapabilityRegistered {
            cap_id,
            agent,
            merchant,
            max_amount,
            expiry_ledger,
            intent_hash,
        }
        .publish(&env);
        Ok(capability)
    }

    /// Revoke a capability before it is used. Owner only. The record is kept
    /// with `active = false` so future attempts return `CapabilityRevoked`.
    pub fn revoke_capability(env: Env, cap_id: BytesN<32>) -> Result<(), Error> {
        require_owner(&env);
        let key = DataKey::Capability(cap_id.clone());
        let mut capability: Capability = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::CapabilityNotFound)?;
        capability.active = false;
        env.storage().persistent().set(&key, &capability);
        bump_persistent(&env, &key);
        bump_instance(&env);

        CapabilityRevoked {
            cap_id,
            agent: capability.agent,
        }
        .publish(&env);
        Ok(())
    }

    /// Arm or disable the autonomous on-chain circuit breaker for `agent`. Owner only.
    ///
    /// When `max_consecutive_denials > 0`, that many consecutive policy or capability
    /// denials signed by `agent` automatically quarantine the agent on-chain
    /// (`AgentAutoQuarantined`). Passing `0` disables the breaker and clears any
    /// active quarantine.
    pub fn configure_circuit_breaker(
        env: Env,
        agent: Address,
        max_consecutive_denials: u32,
    ) -> Result<CircuitBreakerState, Error> {
        let owner = require_owner(&env);
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Policy(agent.clone()))
        {
            return Err(Error::AgentNotFound);
        }
        let key = DataKey::CircuitBreaker(agent.clone());
        let mut state = load_circuit_breaker(&env, &agent);
        let was_quarantined = state.quarantined;
        state.max_consecutive_denials = max_consecutive_denials;
        if max_consecutive_denials == 0 {
            state.consecutive_denials = 0;
            state.quarantined = false;
            state.quarantined_at = 0;
        }
        env.storage().persistent().set(&key, &state);
        bump_persistent(&env, &key);
        bump_instance(&env);

        if was_quarantined && max_consecutive_denials == 0 {
            let zero_cap = BytesN::from_array(&env, &[0u8; 32]);
            advance_audit_chain(
                &env,
                AUDIT_KIND_QUARANTINE_CLEARED,
                DenyReason::None,
                0,
                &zero_cap,
                &agent,
                &owner,
            )?;
            AgentQuarantineCleared {
                agent: agent.clone(),
            }
            .publish(&env);
        }

        CircuitBreakerConfigured {
            agent,
            max_consecutive_denials,
        }
        .publish(&env);
        Ok(state)
    }

    /// Clear an autonomous quarantine on `agent` and reset its denial streak. Owner only.
    pub fn clear_quarantine(env: Env, agent: Address) -> Result<CircuitBreakerState, Error> {
        let owner = require_owner(&env);
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Policy(agent.clone()))
        {
            return Err(Error::AgentNotFound);
        }
        let key = DataKey::CircuitBreaker(agent.clone());
        let mut state = load_circuit_breaker(&env, &agent);
        state.consecutive_denials = 0;
        state.quarantined = false;
        state.quarantined_at = 0;
        env.storage().persistent().set(&key, &state);
        bump_persistent(&env, &key);
        bump_instance(&env);

        let zero_cap = BytesN::from_array(&env, &[0u8; 32]);
        advance_audit_chain(
            &env,
            AUDIT_KIND_QUARANTINE_CLEARED,
            DenyReason::None,
            0,
            &zero_cap,
            &agent,
            &owner,
        )?;
        AgentQuarantineCleared { agent }.publish(&env);
        Ok(state)
    }
}
