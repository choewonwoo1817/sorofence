use super::*;
use crate::audit::load_audit_chain;
use crate::cosign::{compute_cosign_digest_internal, load_cosigner};
use crate::defense::load_circuit_breaker;
use crate::merkle::verify_merkle_internal;
use crate::storage::{
    is_canary_cap, load_owner, load_paused, load_token, load_upgrade_timelock, read_stats,
    token_client,
};

#[contractimpl]
impl OrbitGuardPolicy {
    pub fn get_config(env: Env) -> Config {
        Config {
            owner: load_owner(&env),
            token: load_token(&env),
            paused: load_paused(&env),
        }
    }

    pub fn get_policy(env: Env, agent: Address) -> Option<Policy> {
        env.storage().persistent().get(&DataKey::Policy(agent))
    }

    pub fn get_agents(env: Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::Agents)
            .unwrap_or_else(|| Vec::new(&env))
    }

    /// Daily spend bucket of `agent`. If the stored bucket belongs to an earlier
    /// day, it is reported as `{ day: today, spent: 0 }`.
    pub fn get_daily_spend(env: Env, agent: Address) -> DailySpend {
        let today = env.ledger().timestamp() / DAY_SECONDS;
        let stored: DailySpend = env
            .storage()
            .persistent()
            .get(&DataKey::DailySpend(agent))
            .unwrap_or(DailySpend {
                day: today,
                spent: 0,
            });
        if stored.day == today {
            stored
        } else {
            DailySpend {
                day: today,
                spent: 0,
            }
        }
    }

    /// Registered capability record for `cap_id`, if any (active or revoked).
    pub fn get_capability(env: Env, cap_id: BytesN<32>) -> Option<Capability> {
        env.storage().persistent().get(&DataKey::Capability(cap_id))
    }

    /// Nullifier record for `cap_id`; `Some` means the capability was consumed.
    pub fn get_nullifier(env: Env, cap_id: BytesN<32>) -> Option<ConsumedNullifier> {
        env.storage().persistent().get(&DataKey::Nullifier(cap_id))
    }

    /// True when `cap_id` has been consumed by an approved capability spend.
    pub fn is_nullifier_consumed(env: Env, cap_id: BytesN<32>) -> bool {
        env.storage().persistent().has(&DataKey::Nullifier(cap_id))
    }

    /// Autonomous circuit breaker state for `agent` (returns a disabled default when unconfigured).
    pub fn get_circuit_breaker(env: Env, agent: Address) -> CircuitBreakerState {
        load_circuit_breaker(&env, &agent)
    }

    /// Delegation lineage and budget-conservation metadata for `cap_id`, if delegation was enabled.
    pub fn get_delegation_meta(env: Env, cap_id: BytesN<32>) -> Option<DelegationMeta> {
        env.storage()
            .persistent()
            .get(&DataKey::DelegationMeta(cap_id))
    }

    /// Canary trap metadata for `cap_id`, if registered as an on-chain canary capability.
    pub fn get_canary_meta(env: Env, cap_id: BytesN<32>) -> Option<CanaryMeta> {
        env.storage().persistent().get(&DataKey::Canary(cap_id))
    }

    /// True if `cap_id` is registered as an on-chain canary (honeypot) capability.
    pub fn is_canary_capability(env: Env, cap_id: BytesN<32>) -> bool {
        is_canary_cap(&env, &cap_id)
    }

    /// Current O(1) cryptographic audit hash-chain head (`seq`, `head`, `last_ledger`, `last_timestamp`).
    pub fn get_audit_chain(env: Env) -> AuditChainHead {
        load_audit_chain(&env)
    }

    /// Configured emergency guardian address, if any.
    pub fn get_guardian(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Guardian)
    }

    /// Configured upgrade timelock delay in ledgers (`0` = immediate upgrades allowed).
    pub fn get_upgrade_timelock(env: Env) -> u32 {
        load_upgrade_timelock(&env)
    }

    /// Currently scheduled timelocked WASM upgrade, if any.
    pub fn get_pending_upgrade(env: Env) -> Option<PendingUpgrade> {
        env.storage().instance().get(&DataKey::PendingUpgrade)
    }

    /// Configured O(1) Merkle-Blind private merchant allowlist root for `agent`, if any (v8).
    pub fn get_merchant_merkle_root(env: Env, agent: Address) -> Option<BytesN<32>> {
        env.storage()
            .persistent()
            .get(&DataKey::MerchantMerkleRoot(agent))
    }

    /// Configured Tier-2 semantic firewall co-signer for `agent`, if any (v8).
    pub fn get_cosigner(env: Env, agent: Address) -> Option<CosignerConfig> {
        load_cosigner(&env, &agent)
    }

    /// Configured on-chain `SoroFenceImmuneRegistry` contract address, if any (v10).
    pub fn get_immune_registry(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::ImmuneRegistry)
    }

    /// Pure view helper: verify a salted SHA-256 Merkle inclusion proof for `merchant` (v8).
    pub fn verify_merkle_proof(
        env: Env,
        root: BytesN<32>,
        merchant: Address,
        leaf_salt: BytesN<32>,
        proof: Vec<BytesN<32>>,
    ) -> bool {
        verify_merkle_internal(&env, &root, &merchant, &leaf_salt, &proof)
    }

    /// Pure view helper: compute the exact 32-byte `SF_COSIGN_V1` digest signed by a
    /// Tier-2 semantic firewall Ed25519 co-signer (v8).
    #[allow(clippy::too_many_arguments)]
    pub fn compute_cosign_digest(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        intent_hash: BytesN<32>,
        expiry_ledger: u32,
    ) -> BytesN<32> {
        let contract = env.current_contract_address();
        compute_cosign_digest_internal(
            &env,
            &contract,
            &agent,
            &merchant,
            amount,
            &intent_hash,
            expiry_ledger,
        )
    }

    pub fn get_stats(env: Env) -> Stats {
        read_stats(&env)
    }

    pub fn vault_balance(env: Env) -> i128 {
        token_client(&env).balance(&env.current_contract_address())
    }
}
