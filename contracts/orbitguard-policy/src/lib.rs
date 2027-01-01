#![no_std]
//! # OrbitGuard Policy Guard
//!
//! An on-chain spending policy guard for AI agent wallets on Stellar.
//!
//! A human owner deposits a configured SEP-41 asset (native XLM SAC, USDC SAC, ...)
//! into the vault and registers each AI agent with a [`Policy`]: a per-transaction
//! limit, a daily limit that resets at UTC midnight, an allowlist of merchants, an expiry and an active
//! flag. Agents spend from the vault through [`OrbitGuardPolicy::spend`]; the contract
//! enforces the policy atomically before any token moves.
//!
//! For committed payments and policy denials the outcome is
//! returned as a [`SpendReceipt`], counters are updated in [`Stats`], and a
//! [`SpendApproved`] / [`SpendDenied`] event is published so indexers and the
//! OrbitGuard console can audit what an agent tried to do. Invalid arguments,
//! unsuccessful authorization and reverted transactions leave no such receipt.
//!
//! # v5 — single-use capabilities, nonce nullifiers and intent binding
//!
//! On top of the static per-agent [`Policy`], the owner can register a
//! **single-use, intent-bound [`Capability`]** (keyed by a 32-byte `cap_id`) that
//! authorizes one agent to pay one merchant up to `max_amount` in one token
//! through `expiry_ledger` (inclusive), and only for the exact `intent_hash` commitment of the
//! authorized purchase. [`OrbitGuardPolicy::spend_with_capability`] checks the
//! capability bindings and the base policy atomically, consumes the 32-byte
//! `cap_id` in the persistent **nullifier** (`DataKey::Nullifier`) on approval,
//! and returns deterministic deny reasons (`CapabilityReplayed`, `IntentMismatch`,
//! `CapabilityExpired`, ...) instead of silently reverting. Both outcomes publish
//! events ([`SpendApproved`]/[`SpendDenied`] plus [`CapabilitySpent`]/
//! [`CapabilityDenied`]) so the deny trail is auditable on-chain.
//!
//! [`OrbitGuardPolicy::preview_spend`] runs the exact same evaluation without auth or
//! state changes, so agents can preflight a payment by simulation before signing.
//! The off-chain Python engine (`sorofence_core`, re-exported by
//! `console/preflight.py`) mirrors this logic and is held to it by shared parity
//! vectors (`shared/parity_vectors.json` and `shared/capability_parity_vectors.json`).

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    panic_with_error, token::TokenClient, xdr::ToXdr, Address, Bytes, BytesN, Env, Vec,
};

contractmeta!(key = "binver", val = "10.0.0");
contractmeta!(
    key = "description",
    val = "SoroFence policy guard v10: non-silent active defense with canary traps, O(1) audit hash-chain, Merkle-Blind private allowlists, Tier-2 semantic firewall co-signer, autonomous circuit breaker, A2A sub-delegation, guardian role, timelocked upgrades, and collective immunity"
);

/// Maximum number of agents that can be registered in one vault instance.
/// Bounded so the agent list stored in instance storage can never outgrow the
/// 64 KB ledger-entry limit or turn a listing into a resource-exhaustion vector.
pub const MAX_AGENTS: u32 = 16;

/// Maximum number of merchants in a single agent policy's allowlist.
pub const MAX_MERCHANTS: u32 = 32;

/// Maximum A2A sub-delegation depth (root -> child -> grandchild -> great-grandchild).
/// Each hop reads delegation metadata and at most one parent capability.
pub const MAX_DELEGATION_DEPTH: u32 = 3;

/// Maximum SHA-256 Merkle proof depth for private allowlists (`2^20 = 1,048,576` merchants in 32 B).
pub const MAX_MERKLE_DEPTH: u32 = 20;

/// Length of a policy day bucket (UTC day, in seconds).
pub const DAY_SECONDS: u64 = 86_400;

/// Ledger TTL helpers (ledgers close roughly every 5 seconds).
const DAY_IN_LEDGERS: u32 = 17_280;
const BUMP_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;
const BUMP_TO: u32 = 120 * DAY_IN_LEDGERS;

/// Maximum configurable upgrade timelock delay (30 days in ledgers).
pub const MAX_UPGRADE_TIMELOCK_LEDGERS: u32 = 30 * DAY_IN_LEDGERS;

/// Audit hash-chain event kinds (v7).
pub const AUDIT_KIND_SPEND_APPROVED: u32 = 1;
pub const AUDIT_KIND_SPEND_DENIED: u32 = 2;
pub const AUDIT_KIND_CANARY_TRIGGERED: u32 = 3;
pub const AUDIT_KIND_AUTO_QUARANTINED: u32 = 4;
pub const AUDIT_KIND_QUARANTINE_CLEARED: u32 = 5;
pub const AUDIT_KIND_CAPABILITY_DELEGATED: u32 = 6;
pub const AUDIT_KIND_GUARDIAN_ACTION: u32 = 7;

/// Guardian action codes for [`GuardianActionExecuted`].
pub const GUARDIAN_ACTION_PAUSE: u32 = 1;
pub const GUARDIAN_ACTION_QUARANTINE: u32 = 2;

#[contract]
pub struct OrbitGuardPolicy;

mod administration;
mod audit;
mod capability;
mod cosign;
mod defense;
mod delegation;
mod events;
mod merkle;
mod policy;
mod settlement;
mod storage;
mod types;
mod views;

use defense::validate_policy;
pub use events::*;
use storage::*;
pub use types::*;

#[contractimpl]
impl OrbitGuardPolicy {
    /// Runs once at deploy time. `token` is any SEP-41 token contract — the native
    /// XLM Stellar Asset Contract, a USDC SAC, or a custom asset.
    pub fn __constructor(env: Env, owner: Address, token: Address) {
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Paused, &false);
        env.storage().instance().set(
            &DataKey::Stats,
            &Stats {
                approved_count: 0,
                denied_count: 0,
                total_spent: 0,
                total_deposited: 0,
                total_withdrawn: 0,
            },
        );
        env.storage()
            .instance()
            .set(&DataKey::Agents, &Vec::<Address>::new(&env));
        env.storage().instance().set(
            &DataKey::AuditChain,
            &AuditChainHead {
                seq: 0,
                head: BytesN::from_array(&env, &[0u8; 32]),
                last_ledger: 0,
                last_timestamp: 0,
            },
        );
        env.storage()
            .instance()
            .set(&DataKey::UpgradeTimelockDelay, &0u32);
        bump_instance(&env);
    }

    // ---------------------------------------------------------------------
    // Owner operations
    // ---------------------------------------------------------------------

    /// Deposit `amount` of the vault token from the owner into the guarded vault.
    pub fn deposit(env: Env, amount: i128) -> Result<i128, Error> {
        let owner = require_owner(&env);
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let contract = env.current_contract_address();
        let token = token_client(&env);
        token.transfer(&owner, &contract, &amount);
        let balance = token.balance(&contract);

        let mut stats = read_stats(&env);
        stats.total_deposited = stats
            .total_deposited
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        Deposited {
            from: owner,
            amount,
            vault_balance: balance,
        }
        .publish(&env);
        Ok(balance)
    }

    /// Withdraw `amount` from the vault to `to`. Owner only.
    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<i128, Error> {
        let _owner = require_owner(&env);
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let contract = env.current_contract_address();
        let token = token_client(&env);
        let balance = token.balance(&contract);
        if balance < amount {
            return Err(Error::InsufficientVaultBalance);
        }
        let new_balance = balance.checked_sub(amount).ok_or(Error::Overflow)?;

        let mut stats = read_stats(&env);
        stats.total_withdrawn = stats
            .total_withdrawn
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        token.transfer(&contract, &to, &amount);

        Withdrawn {
            to,
            amount,
            vault_balance: new_balance,
        }
        .publish(&env);
        Ok(new_balance)
    }

    /// Register a new agent with its policy. Owner only.
    pub fn register_agent(env: Env, agent: Address, policy: Policy) -> Result<(), Error> {
        require_owner(&env);
        validate_policy(&env, &policy)?;
        let key = DataKey::Policy(agent.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::AgentAlreadyRegistered);
        }
        let mut agents: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::Agents)
            .unwrap_or_else(|| Vec::new(&env));
        if agents.len() >= MAX_AGENTS {
            return Err(Error::TooManyAgents);
        }
        agents.push_back(agent.clone());
        env.storage().instance().set(&DataKey::Agents, &agents);
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        AgentRegistered {
            agent,
            per_tx_limit: policy.per_tx_limit,
            daily_limit: policy.daily_limit,
            expires_at: policy.expires_at,
        }
        .publish(&env);
        Ok(())
    }

    /// Replace the policy of an already registered agent (also used to re-activate
    /// a revoked agent by passing `active = true`). Owner only.
    pub fn update_policy(env: Env, agent: Address, policy: Policy) -> Result<(), Error> {
        require_owner(&env);
        let key = DataKey::Policy(agent.clone());
        if !env.storage().persistent().has(&key) {
            return Err(Error::AgentNotFound);
        }
        validate_policy(&env, &policy)?;
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        PolicyUpdated {
            agent,
            per_tx_limit: policy.per_tx_limit,
            daily_limit: policy.daily_limit,
            expires_at: policy.expires_at,
            active: policy.active,
        }
        .publish(&env);
        Ok(())
    }

    /// Revoke an agent: all future spends are denied with `AgentRevoked`.
    /// The policy record is kept for auditability. Owner only.
    pub fn revoke_agent(env: Env, agent: Address) -> Result<(), Error> {
        require_owner(&env);
        let key = DataKey::Policy(agent.clone());
        let mut policy: Policy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::AgentNotFound)?;
        policy.active = false;
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        AgentRevoked { agent }.publish(&env);
        Ok(())
    }
}

#[cfg(test)]
mod test;
