use super::*;
use crate::audit::advance_audit_chain;
use crate::defense::load_circuit_breaker;
use crate::storage::{
    bump_instance, bump_persistent, load_upgrade_timelock, require_guardian, require_owner,
};

#[contractimpl]
impl OrbitGuardPolicy {
    // ---------------------------------------------------------------------
    // Guardian role & timelocked upgrade (separation of privilege — v7)
    // ---------------------------------------------------------------------

    /// Assign or clear the emergency guardian address. Owner only.
    ///
    /// Separation of privilege: the guardian can ONLY trigger emergency pause
    /// (`guardian_pause`) or agent quarantine (`guardian_quarantine`). It can
    /// never unpause, withdraw funds, modify policies, or upgrade code.
    pub fn set_guardian(env: Env, guardian: Option<Address>) -> Result<(), Error> {
        require_owner(&env);
        match &guardian {
            Some(addr) => env.storage().instance().set(&DataKey::Guardian, addr),
            None => env.storage().instance().remove(&DataKey::Guardian),
        }
        bump_instance(&env);
        GuardianUpdated { guardian }.publish(&env);
        Ok(())
    }

    /// Emergency pause callable only by the configured guardian.
    pub fn guardian_pause(env: Env) -> Result<(), Error> {
        let guardian = require_guardian(&env)?;
        env.storage().instance().set(&DataKey::Paused, &true);
        bump_instance(&env);
        let zero_cap = BytesN::from_array(&env, &[0u8; 32]);
        let contract = env.current_contract_address();
        advance_audit_chain(
            &env,
            AUDIT_KIND_GUARDIAN_ACTION,
            DenyReason::VaultPaused,
            0,
            &zero_cap,
            &guardian,
            &contract,
        )?;
        VaultPausedChanged { paused: true }.publish(&env);
        GuardianActionExecuted {
            guardian,
            action: GUARDIAN_ACTION_PAUSE,
            target: contract,
        }
        .publish(&env);
        Ok(())
    }

    /// Emergency per-agent quarantine callable only by the configured guardian.
    pub fn guardian_quarantine(env: Env, agent: Address) -> Result<CircuitBreakerState, Error> {
        let guardian = require_guardian(&env)?;
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Policy(agent.clone()))
        {
            return Err(Error::AgentNotFound);
        }
        let now = env.ledger().timestamp();
        let key = DataKey::CircuitBreaker(agent.clone());
        let mut state = load_circuit_breaker(&env, &agent);
        state.quarantined = true;
        state.quarantined_at = now;
        state.last_deny_reason = DenyReason::AgentQuarantined;
        env.storage().persistent().set(&key, &state);
        bump_persistent(&env, &key);
        bump_instance(&env);

        let zero_cap = BytesN::from_array(&env, &[0u8; 32]);
        advance_audit_chain(
            &env,
            AUDIT_KIND_GUARDIAN_ACTION,
            DenyReason::AgentQuarantined,
            0,
            &zero_cap,
            &agent,
            &guardian,
        )?;
        AgentAutoQuarantined {
            agent: agent.clone(),
            consecutive_denials: state.consecutive_denials,
            last_reason: DenyReason::AgentQuarantined,
            quarantined_at: now,
        }
        .publish(&env);
        GuardianActionExecuted {
            guardian,
            action: GUARDIAN_ACTION_QUARANTINE,
            target: agent,
        }
        .publish(&env);
        Ok(state)
    }

    /// Configure the upgrade timelock delay in ledgers. Owner only.
    ///
    /// Once `delay_ledgers > 0`, direct `upgrade()` calls are rejected with
    /// `Error::UpgradeTimelockActive` and upgrades must go through
    /// `schedule_upgrade` -> wait `delay_ledgers` -> `execute_upgrade`.
    pub fn configure_upgrade_timelock(env: Env, delay_ledgers: u32) -> Result<u32, Error> {
        require_owner(&env);
        if delay_ledgers > MAX_UPGRADE_TIMELOCK_LEDGERS {
            return Err(Error::InvalidTimelockDelay);
        }
        let current_delay = load_upgrade_timelock(&env);
        // Prevent instant bypass of an active upgrade timelock by decreasing delay_ledgers.
        if current_delay > 0 && delay_ledgers < current_delay {
            return Err(Error::UpgradeTimelockActive);
        }
        env.storage()
            .instance()
            .set(&DataKey::UpgradeTimelockDelay, &delay_ledgers);
        bump_instance(&env);
        UpgradeTimelockConfigured { delay_ledgers }.publish(&env);
        Ok(delay_ledgers)
    }

    /// Schedule a contract WASM upgrade subject to the configured timelock. Owner only.
    pub fn schedule_upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<PendingUpgrade, Error> {
        require_owner(&env);
        let delay = load_upgrade_timelock(&env);
        let now_ledger = env.ledger().sequence();
        let execute_after_ledger = now_ledger.checked_add(delay).ok_or(Error::Overflow)?;
        let pending = PendingUpgrade {
            wasm_hash: new_wasm_hash.clone(),
            scheduled_at_ledger: now_ledger,
            execute_after_ledger,
        };
        env.storage()
            .instance()
            .set(&DataKey::PendingUpgrade, &pending);
        bump_instance(&env);
        UpgradeScheduled {
            wasm_hash: new_wasm_hash,
            scheduled_at_ledger: now_ledger,
            execute_after_ledger,
        }
        .publish(&env);
        Ok(pending)
    }

    /// Cancel a pending scheduled upgrade. Owner only.
    pub fn cancel_upgrade(env: Env) -> Result<(), Error> {
        require_owner(&env);
        let pending: PendingUpgrade = env
            .storage()
            .instance()
            .get(&DataKey::PendingUpgrade)
            .ok_or(Error::NoPendingUpgrade)?;
        env.storage().instance().remove(&DataKey::PendingUpgrade);
        bump_instance(&env);
        UpgradeCancelled {
            wasm_hash: pending.wasm_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Execute a previously scheduled upgrade once its timelock has elapsed. Owner only.
    pub fn execute_upgrade(env: Env) -> Result<(), Error> {
        require_owner(&env);
        let pending: PendingUpgrade = env
            .storage()
            .instance()
            .get(&DataKey::PendingUpgrade)
            .ok_or(Error::NoPendingUpgrade)?;
        let now_ledger = env.ledger().sequence();
        if now_ledger < pending.execute_after_ledger {
            return Err(Error::UpgradeTimelockNotElapsed);
        }
        env.storage().instance().remove(&DataKey::PendingUpgrade);
        env.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(
                pending.wasm_hash.clone(),
            ));
        bump_instance(&env);
        UpgradeExecuted {
            wasm_hash: pending.wasm_hash,
            executed_at_ledger: now_ledger,
        }
        .publish(&env);
        Ok(())
    }

    /// Global kill switch for agent spending. Deposits and withdrawals still work. Owner only.
    pub fn set_paused(env: Env, paused: bool) -> Result<(), Error> {
        require_owner(&env);
        env.storage().instance().set(&DataKey::Paused, &paused);
        bump_instance(&env);
        VaultPausedChanged { paused }.publish(&env);
        Ok(())
    }

    /// Upgrade the contract code directly when no timelock delay is configured. Owner only.
    ///
    /// When `UpgradeTimelockDelay > 0`, returns `Err(Error::UpgradeTimelockActive)` so
    /// upgrades must go through `schedule_upgrade` + `execute_upgrade`.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), Error> {
        require_owner(&env);
        if load_upgrade_timelock(&env) > 0 || env.storage().instance().has(&DataKey::PendingUpgrade)
        {
            return Err(Error::UpgradeTimelockActive);
        }
        env.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(new_wasm_hash.clone()));
        bump_instance(&env);
        UpgradeExecuted {
            wasm_hash: new_wasm_hash,
            executed_at_ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    // ---------------------------------------------------------------------
    // v8: Merkle-Blind private allowlists & Tier-2 semantic firewall co-signer
    // ---------------------------------------------------------------------

    /// Set or clear an O(1) 32-byte SHA-256 Merkle root of private allowlisted merchants
    /// for `agent`. Owner only.
    ///
    /// When set, `spend_guarded` verifies a salted O(log N) SHA-256 inclusion proof
    /// (up to `2^20 = 1,048,576` leaves). The root hides the full list, while
    /// payment arguments and events identify the individual merchant.
    /// Passing `None` clears the Merkle root.
    pub fn set_merchant_merkle_root(
        env: Env,
        agent: Address,
        root: Option<BytesN<32>>,
    ) -> Result<(), Error> {
        require_owner(&env);
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Policy(agent.clone()))
        {
            return Err(Error::AgentNotFound);
        }
        let key = DataKey::MerchantMerkleRoot(agent.clone());
        let (has_root, event_root) = match root {
            Some(r) => {
                env.storage().persistent().set(&key, &r);
                bump_persistent(&env, &key);
                (true, r)
            }
            None => {
                env.storage().persistent().remove(&key);
                (false, BytesN::from_array(&env, &[0u8; 32]))
            }
        };
        bump_instance(&env);
        MerchantMerkleRootUpdated {
            agent,
            has_root,
            root: event_root,
        }
        .publish(&env);
        Ok(())
    }

    /// Configure a Tier-2 out-of-band semantic firewall Ed25519 co-signer for `agent`.
    /// Owner only.
    ///
    /// Once enabled, ordinary spends above the threshold require switching to
    /// `spend_guarded` with a single-use Ed25519 co-signature over
    /// `compute_cosign_digest(...)`. Capability payments use a separate grant.
    pub fn configure_cosigner(
        env: Env,
        agent: Address,
        pubkey: BytesN<32>,
        fast_lane_limit: i128,
        enabled: bool,
    ) -> Result<CosignerConfig, Error> {
        require_owner(&env);
        if fast_lane_limit < 0 {
            return Err(Error::InvalidPolicy);
        }
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Policy(agent.clone()))
        {
            return Err(Error::AgentNotFound);
        }
        let cfg = CosignerConfig {
            pubkey: pubkey.clone(),
            fast_lane_limit,
            enabled,
        };
        let key = DataKey::Cosigner(agent.clone());
        env.storage().persistent().set(&key, &cfg);
        bump_persistent(&env, &key);
        bump_instance(&env);
        CosignerConfigured {
            agent,
            pubkey,
            fast_lane_limit,
            enabled,
        }
        .publish(&env);
        Ok(cfg)
    }

    /// Bind or detach an on-chain `SoroFenceImmuneRegistry` for 1-ledger cross-vault
    /// collective immunity (v10). Owner only.
    pub fn set_immune_registry(env: Env, registry: Option<Address>) {
        require_owner(&env);
        match registry {
            Some(addr) => env
                .storage()
                .instance()
                .set(&DataKey::ImmuneRegistry, &addr),
            None => env.storage().instance().remove(&DataKey::ImmuneRegistry),
        }
        bump_instance(&env);
    }
}
