#![no_std]
//! # SoroFence ZK Budget (`SoroFenceZKBudget` — v9)
//!
//! Zero-trusted-setup, homomorphic **BN254 Zero-Knowledge Private Budget Verifier**
//! built natively on Stellar Protocol 25/26+ `env.crypto().bn254()` host functions
//! (`g1_add`, `g1_mul`, `g1_msm`, `g1_is_on_curve`, `fr_sub`).
//!
//! ## Problem Solved
//! On public blockchains, storing an AI agent's `daily_limit` in plaintext leaks
//! confidential treasury caps to adversaries and prompt-injected agents, enabling
//! exact-limit probing and MEV/pricing exploitation.
//!
//! ## Cryptographic Design
//! 1. **Zero Plaintext Budget On-Chain:** `register_zk_agent` stores ONLY the 64-byte
//!    BN254 Pedersen commitment `C_limit = limit_units * G + r_limit * H`.
//!    Generator `H` is derived deterministically via SHA-256 try-and-increment
//!    (`b"SF_BN254_PEDERSEN_H_V1" || u32_be(4)`), requiring zero trusted setup.
//! 2. **Homomorphic Remaining-Budget Computation:** When an agent requests
//!    `amount_units`, the contract computes:
//!    `C_rem = C_limit + (-new_spent_units) * G` natively in BN254 G1.
//! 3. **12/16-bit CDS 1-out-of-2 Sigma OR-Proof:** The agent submits 12 or 16 bit commitments
//!    `B_0..B_(n-1)` and Sigma OR-proofs proving every `b_i ∈ {0, 1}`. The contract
//!    checks `Σ (2^i * B_i) == C_rem` in a single native `g1_msm` host call and
//!    verifies all bit OR-proofs bound via Fiat-Shamir to
//!    `(contract, agent, merchant, intent_hash, utc_day, bit_index, C_limit, C_rem)`.
//! 4. **Non-Silent Deny Trail + Single-Use Proof Nullifier:** Invalid, replayed, or
//!    over-budget proofs rejected by the verifier emit a `ZkSpendDenied`
//!    event, increment `Stats.denied`, and transfer 0 tokens.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    crypto::bn254::{Bn254Fr, Bn254G1Affine},
    panic_with_error, token,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Vec, U256,
};

contractmeta!(key = "binver", val = "1.0.0");
contractmeta!(
    key = "description",
    val = "SoroFence ZK Budget: native Stellar BN254 Pedersen + 12/16-bit CDS Sigma OR-Proof verifier enforcing hidden AI-agent daily spending budgets with zero trusted setup"
);

pub const ZK_BIT_WIDTH: u32 = 16;
pub const MAX_MERCHANTS: u32 = 32;
pub const DAY_SECONDS: u64 = 86_400;

const DAY_IN_LEDGERS: u32 = 17_280;
const BUMP_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;
const BUMP_TO: u32 = 120 * DAY_IN_LEDGERS;

// BN254 base field modulus p (big-endian)
const BN254_P_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

// -G = (1, p - 2) in BN254 G1 uncompressed 64-byte big-endian format
const BN254_NEG_G_BYTES: [u8; 64] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x45,
];

// Nothing-up-my-sleeve second generator H derived via SHA-256(b"SF_BN254_PEDERSEN_H_V1" || 4u32_be)
const BN254_H_BYTES: [u8; 64] = [
    0x2a, 0x36, 0x90, 0xf7, 0x04, 0x9a, 0x6b, 0x91, 0x85, 0xd1, 0x12, 0xa2, 0xe5, 0xf4, 0x5a, 0x2c,
    0x75, 0x03, 0x96, 0x0c, 0x31, 0x82, 0x40, 0x14, 0x6f, 0xef, 0x90, 0x7c, 0xc6, 0x0e, 0x85, 0x5e,
    0x10, 0x54, 0x64, 0xf3, 0xee, 0x0b, 0x8a, 0x9e, 0x88, 0x61, 0xde, 0xa8, 0x93, 0xc5, 0xd8, 0x00,
    0xdf, 0xa7, 0x37, 0xc5, 0x9a, 0xff, 0xf1, 0xc7, 0xb2, 0x68, 0x89, 0xe7, 0x26, 0x5d, 0xad, 0x04,
];

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Owner,
    Token,
    Paused,
    Stats,
    ZkPolicy(Address),
    DailyUnits(Address),
    Nullifier(BytesN<32>),
    ImmuneRegistry,
}

#[soroban_sdk::contractclient(name = "ImmuneRegistryClient")]
pub trait ImmuneRegistryInterface {
    fn is_blocked(env: Env, target: Address) -> bool;
}

/// Private-budget agent policy. Stores ZERO plaintext daily budget on-chain.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZkAgentPolicy {
    pub active: bool,
    /// Pedersen commitment `C_limit = limit_units * G + r_limit * H` (64B BN254 G1).
    pub limit_commitment: BytesN<64>,
    // At 0.1 XLM/unit the 16-bit maximum is 6,553.5 XLM (65,535 units).
    // The deployed ABI documentation below gives the 12-bit example (4,095 units).
    /// Stroops per budget unit (e.g. `1_000_000` = 0.1 XLM/unit -> up to 409.5 XLM hidden limit).
    pub unit_stroops: i128,
    /// Public per-tx unit cap (0 < per_tx_max_units <= 65535).
    pub per_tx_max_units: u32,
    pub allowed_merchants: Vec<Address>,
    /// UTC unix timestamp expiry (`0` = no expiry).
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DailyUnitsRecord {
    pub day: u64,
    pub spent_units: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZkBitProof {
    pub bit_commit: BytesN<64>,
    pub a0: BytesN<64>,
    pub a1: BytesN<64>,
    pub c0: BytesN<32>,
    pub s0: BytesN<32>,
    pub s1: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZkRangeProof {
    pub bits: Vec<ZkBitProof>,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ZkDenyReason {
    None = 0,
    VaultPaused = 1,
    AgentNotRegistered = 2,
    AgentRevoked = 3,
    PolicyExpired = 4,
    MerchantNotAllowed = 5,
    ExceedsPerTxLimit = 6,
    InsufficientVaultBalance = 7,
    ZkProofInvalid = 8,
    ZkProofReplayed = 9,
    ImmuneBlocked = 10,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZkSpendReceipt {
    pub approved: bool,
    pub reason: ZkDenyReason,
    pub amount_stroops: i128,
    pub spent_today_units: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZkStats {
    pub approved: u64,
    pub denied: u64,
    pub total_spent_stroops: i128,
    pub zk_proofs_verified: u64,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
    InvalidAmount = 2,
    InvalidPolicy = 3,
    InvalidCommitment = 4,
    TooManyMerchants = 5,
    AgentNotFound = 6,
    InsufficientVaultBalance = 7,
}

#[contractevent]
pub struct ZkVaultDeposited {
    #[topic]
    pub from: Address,
    pub amount: i128,
}

#[contractevent]
pub struct ZkVaultWithdrawn {
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contractevent]
pub struct ZkAgentRegistered {
    #[topic]
    pub agent: Address,
    pub limit_commitment: BytesN<64>,
    pub unit_stroops: i128,
    pub per_tx_max_units: u32,
}

#[contractevent]
pub struct ZkAgentRevoked {
    #[topic]
    pub agent: Address,
}

#[contractevent]
pub struct ZkSpendApproved {
    #[topic]
    pub agent: Address,
    #[topic]
    pub merchant: Address,
    pub amount_units: u32,
    pub amount_stroops: i128,
    pub spent_today_units: u32,
    pub intent_hash: BytesN<32>,
}

#[contractevent]
pub struct ZkSpendDenied {
    #[topic]
    pub agent: Address,
    #[topic]
    pub merchant: Address,
    pub amount_units: u32,
    pub reason: ZkDenyReason,
    pub intent_hash: BytesN<32>,
}

#[contract]
pub struct SoroFenceZKBudget;

#[contractimpl]
impl SoroFenceZKBudget {
    pub fn __constructor(env: Env, owner: Address, token: Address) {
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Paused, &false);
        env.storage().instance().set(
            &DataKey::Stats,
            &ZkStats {
                approved: 0,
                denied: 0,
                total_spent_stroops: 0,
                zk_proofs_verified: 0,
            },
        );
        bump_instance(&env);
    }

    /// Deposit SEP-41 tokens into the ZK budget vault.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<(), Error> {
        from.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let token_addr = load_token(&env);
        let client = token::Client::new(&env, &token_addr);
        client.transfer(&from, &env.current_contract_address(), &amount);
        bump_instance(&env);
        ZkVaultDeposited { from, amount }.publish(&env);
        Ok(())
    }

    /// Withdraw SEP-41 tokens back to `to`. Owner only.
    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<(), Error> {
        let owner = load_owner(&env);
        owner.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let token_addr = load_token(&env);
        let client = token::Client::new(&env, &token_addr);
        let bal = client.balance(&env.current_contract_address());
        if bal < amount {
            return Err(Error::InsufficientVaultBalance);
        }
        client.transfer(&env.current_contract_address(), &to, &amount);
        bump_instance(&env);
        ZkVaultWithdrawn { to, amount }.publish(&env);
        Ok(())
    }

    /// Pause or unpause the ZK vault. Owner only.
    pub fn set_paused(env: Env, paused: bool) {
        let owner = load_owner(&env);
        owner.require_auth();
        env.storage().instance().set(&DataKey::Paused, &paused);
        bump_instance(&env);
    }

    /// Owner selects the registry queried before each budget proof check.
    pub fn set_immune_registry(env: Env, registry: Option<Address>) {
        let owner = load_owner(&env);
        owner.require_auth();
        match registry {
            Some(addr) => env
                .storage()
                .instance()
                .set(&DataKey::ImmuneRegistry, &addr),
            None => env.storage().instance().remove(&DataKey::ImmuneRegistry),
        }
        bump_instance(&env);
    }

    /// Register an AI agent with a hidden BN254 Pedersen commitment `limit_commitment`.
    /// The owner can change the unit value only before the first spend of a UTC day.
    pub fn register_zk_agent(
        env: Env,
        agent: Address,
        limit_commitment: BytesN<64>,
        unit_stroops: i128,
        per_tx_max_units: u32,
        allowed_merchants: Vec<Address>,
        expires_at: u64,
    ) -> Result<ZkAgentPolicy, Error> {
        let owner = load_owner(&env);
        owner.require_auth();

        if unit_stroops <= 0
            || per_tx_max_units == 0
            || per_tx_max_units > 65_535
            || unit_stroops.checked_mul(per_tx_max_units as i128).is_none()
        {
            return Err(Error::InvalidPolicy);
        }
        if allowed_merchants.len() > MAX_MERCHANTS {
            return Err(Error::TooManyMerchants);
        }
        if expires_at != 0 && expires_at <= env.ledger().timestamp() {
            return Err(Error::InvalidPolicy);
        }
        if parse_g1_on_curve(&env, &limit_commitment).is_none() {
            return Err(Error::InvalidCommitment);
        }

        // DailyUnits stores a count. Keep its denomination stable after the
        // first payment so a policy update cannot reprice earlier purchases.
        let key = DataKey::ZkPolicy(agent.clone());
        let previous: Option<ZkAgentPolicy> = env.storage().persistent().get(&key);
        if previous.is_some_and(|p| p.unit_stroops != unit_stroops)
            && load_spent_today(&env, &agent, env.ledger().timestamp() / DAY_SECONDS) != 0
        {
            return Err(Error::InvalidPolicy);
        }

        let policy = ZkAgentPolicy {
            active: true,
            limit_commitment: limit_commitment.clone(),
            unit_stroops,
            per_tx_max_units,
            allowed_merchants,
            expires_at,
        };
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        ZkAgentRegistered {
            agent,
            limit_commitment,
            unit_stroops,
            per_tx_max_units,
        }
        .publish(&env);

        Ok(policy)
    }

    /// Revoke a registered ZK agent. Owner only.
    pub fn revoke_zk_agent(env: Env, agent: Address) -> Result<(), Error> {
        let owner = load_owner(&env);
        owner.require_auth();
        let key = DataKey::ZkPolicy(agent.clone());
        let mut policy: ZkAgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::AgentNotFound)?;
        policy.active = false;
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);
        ZkAgentRevoked { agent }.publish(&env);
        Ok(())
    }

    /// Upgrade contract WASM hash. Owner only.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        let owner = load_owner(&env);
        owner.require_auth();
        bump_instance(&env);
        env.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(new_wasm_hash));
    }

    /// Execute an AI-agent spend authorized by a native BN254 12/16-bit ZK Range Proof
    /// proving `spent_today_units + amount_units <= hidden_daily_limit` without revealing
    /// the daily limit on-chain.
    ///
    /// Invalid or over-budget proofs are non-silently denied (`ZkSpendDenied` event,
    /// 0 tokens moved, `approved == false`).
    pub fn spend_with_zk_proof(
        env: Env,
        agent: Address,
        merchant: Address,
        amount_units: u32,
        intent_hash: BytesN<32>,
        proof: ZkRangeProof,
    ) -> Result<ZkSpendReceipt, Error> {
        agent.require_auth();
        if amount_units == 0 || intent_hash == BytesN::from_array(&env, &[0u8; 32]) {
            return Err(Error::InvalidAmount);
        }

        let now = env.ledger().timestamp();
        let day = now / DAY_SECONDS;
        let current_spent = load_spent_today(&env, &agent, day);

        let deny = |reason: ZkDenyReason| -> Result<ZkSpendReceipt, Error> {
            let mut stats = load_stats(&env);
            stats.denied = stats.denied.saturating_add(1);
            env.storage().instance().set(&DataKey::Stats, &stats);
            bump_instance(&env);
            ZkSpendDenied {
                agent: agent.clone(),
                merchant: merchant.clone(),
                amount_units,
                reason,
                intent_hash: intent_hash.clone(),
            }
            .publish(&env);
            Ok(ZkSpendReceipt {
                approved: false,
                reason,
                amount_stroops: 0,
                spent_today_units: current_spent,
            })
        };

        if load_paused(&env) {
            return deny(ZkDenyReason::VaultPaused);
        }

        let policy_key = DataKey::ZkPolicy(agent.clone());
        let policy: ZkAgentPolicy = match env.storage().persistent().get(&policy_key) {
            Some(p) => p,
            None => return deny(ZkDenyReason::AgentNotRegistered),
        };
        if !policy.active {
            return deny(ZkDenyReason::AgentRevoked);
        }
        if policy.expires_at != 0 && now > policy.expires_at {
            return deny(ZkDenyReason::PolicyExpired);
        }
        if !merchant_allowed(&policy.allowed_merchants, &merchant) {
            return deny(ZkDenyReason::MerchantNotAllowed);
        }
        // Check the registry before running the budget proof verifier.
        if is_immune_blocked(&env, &merchant) {
            return deny(ZkDenyReason::ImmuneBlocked);
        }
        if amount_units > policy.per_tx_max_units {
            return deny(ZkDenyReason::ExceedsPerTxLimit);
        }

        let new_spent = match current_spent.checked_add(amount_units) {
            Some(v) => v,
            None => return deny(ZkDenyReason::ZkProofInvalid),
        };
        let amount_stroops = match policy.unit_stroops.checked_mul(amount_units as i128) {
            Some(v) if v > 0 => v,
            _ => return Err(Error::InvalidAmount),
        };

        // Single-use intent nullifier keyed by (contract, agent, intent_hash) so an
        // identical intent cannot be replayed on subsequent spends or days.
        let contract = env.current_contract_address();
        let nullifier = compute_proof_nullifier(&env, &contract, &agent, &intent_hash);
        let nullifier_key = DataKey::Nullifier(nullifier);
        if env.storage().persistent().has(&nullifier_key) {
            return deny(ZkDenyReason::ZkProofReplayed);
        }

        let token_addr = load_token(&env);
        let client = token::Client::new(&env, &token_addr);
        let vault_bal = client.balance(&contract);
        if vault_bal < amount_stroops {
            return deny(ZkDenyReason::InsufficientVaultBalance);
        }

        // Native Stellar BN254 12/16-bit CDS Sigma OR-Proof + homomorphic g1_msm check
        let valid = verify_zk_range_internal(
            &env,
            &contract,
            &agent,
            &merchant,
            &intent_hash,
            day,
            &policy.limit_commitment,
            new_spent,
            &proof,
        );
        if !valid {
            return deny(ZkDenyReason::ZkProofInvalid);
        }

        // Effects before interaction: record daily spend, consume nullifier, update stats
        let daily_key = DataKey::DailyUnits(agent.clone());
        env.storage().persistent().set(
            &daily_key,
            &DailyUnitsRecord {
                day,
                spent_units: new_spent,
            },
        );
        // Budget rollover follows UTC. Only the hot storage window is short.
        env.storage().persistent().extend_ttl(&daily_key, DAY_IN_LEDGERS, 2 * DAY_IN_LEDGERS);

        env.storage().persistent().set(&nullifier_key, &true);
        // Keep a persistent marker. Restoring archived state must still refuse a replay.
        env.storage().persistent().extend_ttl(&nullifier_key, DAY_IN_LEDGERS, DAY_IN_LEDGERS);
        bump_persistent(&env, &policy_key);

        let mut stats = load_stats(&env);
        stats.approved = stats.approved.saturating_add(1);
        stats.zk_proofs_verified = stats.zk_proofs_verified.saturating_add(1);
        stats.total_spent_stroops = stats.total_spent_stroops.saturating_add(amount_stroops);
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        // Transfer tokens atomically after all checks & state updates
        client.transfer(&contract, &merchant, &amount_stroops);

        ZkSpendApproved {
            agent,
            merchant,
            amount_units,
            amount_stroops,
            spent_today_units: new_spent,
            intent_hash,
        }
        .publish(&env);

        Ok(ZkSpendReceipt {
            approved: true,
            reason: ZkDenyReason::None,
            amount_stroops,
            spent_today_units: new_spent,
        })
    }

    // ---------------------------------------------------------------------
    // Read-only views
    // ---------------------------------------------------------------------

    /// Pure view helper verifying a 12/16-bit BN254 ZK budget range proof on-chain.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_zk_range_proof(
        env: Env,
        agent: Address,
        merchant: Address,
        intent_hash: BytesN<32>,
        day: u64,
        limit_commitment: BytesN<64>,
        new_spent_units: u32,
        proof: ZkRangeProof,
    ) -> bool {
        let contract = env.current_contract_address();
        verify_zk_range_internal(
            &env,
            &contract,
            &agent,
            &merchant,
            &intent_hash,
            day,
            &limit_commitment,
            new_spent_units,
            &proof,
        )
    }

    pub fn get_zk_policy(env: Env, agent: Address) -> Option<ZkAgentPolicy> {
        env.storage().persistent().get(&DataKey::ZkPolicy(agent))
    }

    pub fn get_spent_today_units(env: Env, agent: Address) -> u32 {
        let day = env.ledger().timestamp() / DAY_SECONDS;
        load_spent_today(&env, &agent, day)
    }

    pub fn get_stats(env: Env) -> ZkStats {
        load_stats(&env)
    }

    pub fn is_paused(env: Env) -> bool {
        load_paused(&env)
    }

    pub fn get_owner(env: Env) -> Address {
        load_owner(&env)
    }

    pub fn get_token(env: Env) -> Address {
        load_token(&env)
    }

    pub fn get_immune_registry(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::ImmuneRegistry)
    }

    pub fn vault_balance(env: Env) -> i128 {
        let token_addr = load_token(&env);
        token::Client::new(&env, &token_addr).balance(&env.current_contract_address())
    }
}

// -------------------------------------------------------------------------
// Internal BN254 ZK Verification & Storage Helpers
// -------------------------------------------------------------------------

fn bump_instance(env: &Env) {
    env.storage().instance().extend_ttl(BUMP_THRESHOLD, BUMP_TO);
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, BUMP_THRESHOLD, BUMP_TO);
}

fn load_owner(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Owner)
        .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized))
}

fn is_immune_blocked(env: &Env, merchant: &Address) -> bool {
    match env
        .storage()
        .instance()
        .get::<DataKey, Address>(&DataKey::ImmuneRegistry)
    {
        Some(reg_addr) => ImmuneRegistryClient::new(env, &reg_addr).is_blocked(merchant),
        None => false,
    }
}

fn load_token(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Token)
        .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized))
}

fn load_paused(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Paused)
        .unwrap_or(false)
}

fn load_stats(env: &Env) -> ZkStats {
    env.storage()
        .instance()
        .get(&DataKey::Stats)
        .unwrap_or(ZkStats {
            approved: 0,
            denied: 0,
            total_spent_stroops: 0,
            zk_proofs_verified: 0,
        })
}

fn load_spent_today(env: &Env, agent: &Address, day: u64) -> u32 {
    match env
        .storage()
        .persistent()
        .get::<DataKey, DailyUnitsRecord>(&DataKey::DailyUnits(agent.clone()))
    {
        Some(rec) if rec.day == day => rec.spent_units,
        _ => 0,
    }
}

fn merchant_allowed(list: &Vec<Address>, merchant: &Address) -> bool {
    let len = list.len();
    for i in 0..len {
        if let Some(m) = list.get(i) {
            if &m == merchant {
                return true;
            }
        }
    }
    false
}

fn compute_proof_nullifier(
    env: &Env,
    contract: &Address,
    agent: &Address,
    intent_hash: &BytesN<32>,
) -> BytesN<32> {
    let mut pre = Bytes::from_slice(env, b"SF_ZK_NULLIFIER_V1");
    pre.append(&contract.clone().to_xdr(env));
    pre.append(&agent.clone().to_xdr(env));
    pre.append(&Bytes::from_slice(env, &intent_hash.to_array()));
    env.crypto().sha256(&pre).into()
}

/// Safely validate raw 64-byte BN254 G1 encoding without trapping on malformed bytes.
fn parse_g1_on_curve(env: &Env, raw: &BytesN<64>) -> Option<Bn254G1Affine> {
    let arr = raw.to_array();
    // Flag bits 0x80 / 0x40 must be unset in Soroban Ethereum-compatible G1 encoding
    if (arr[0] & 0xC0) != 0 {
        return None;
    }
    // Check both coordinates strictly < BN254 base field modulus p (big-endian lex check)
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&arr[..32]);
    y.copy_from_slice(&arr[32..]);
    if x >= BN254_P_BE || y >= BN254_P_BE {
        return None;
    }
    let pt = Bn254G1Affine::from_bytes(raw.clone());
    if env.crypto().bn254().g1_is_on_curve(&pt) {
        Some(pt)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_bit_challenge(
    env: &Env,
    contract_xdr: &Bytes,
    agent_xdr: &Bytes,
    merchant_xdr: &Bytes,
    intent_hash: &BytesN<32>,
    day: u64,
    bit_index: u32,
    limit_commitment: &BytesN<64>,
    c_rem_bytes: &BytesN<64>,
    bit_commit: &BytesN<64>,
    a0: &BytesN<64>,
    a1: &BytesN<64>,
) -> Bn254Fr {
    let mut pre = Bytes::from_slice(env, b"SF_ZK_BIT_V1");
    pre.append(contract_xdr);
    pre.append(agent_xdr);
    pre.append(merchant_xdr);
    pre.append(&Bytes::from_slice(env, &intent_hash.to_array()));
    pre.append(&Bytes::from_slice(env, &day.to_be_bytes()));
    pre.append(&Bytes::from_slice(env, &bit_index.to_be_bytes()));
    pre.append(&Bytes::from_slice(env, &limit_commitment.to_array()));
    pre.append(&Bytes::from_slice(env, &c_rem_bytes.to_array()));
    pre.append(&Bytes::from_slice(env, &bit_commit.to_array()));
    pre.append(&Bytes::from_slice(env, &a0.to_array()));
    pre.append(&Bytes::from_slice(env, &a1.to_array()));
    let digest: BytesN<32> = env.crypto().sha256(&pre).into();
    Bn254Fr::from_bytes(digest)
}

#[allow(clippy::too_many_arguments)]
fn verify_zk_range_internal(
    env: &Env,
    contract: &Address,
    agent: &Address,
    merchant: &Address,
    intent_hash: &BytesN<32>,
    day: u64,
    limit_commitment: &BytesN<64>,
    new_spent_units: u32,
    proof: &ZkRangeProof,
) -> bool {
    let width = proof.bits.len();
    if !matches!(width, 12 | ZK_BIT_WIDTH) {
        return false;
    }

    let limit_pt = match parse_g1_on_curve(env, limit_commitment) {
        Some(p) => p,
        None => return false,
    };

    let bn = env.crypto().bn254();
    let neg_g = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_NEG_G_BYTES));
    let h_gen = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_H_BYTES));

    // Homomorphic remaining budget commitment: C_rem = C_limit + (-new_spent_units) * G
    let spent_scalar = Bn254Fr::from_u256(U256::from_u32(env, new_spent_units));
    let neg_spent_g = bn.g1_mul(&neg_g, &spent_scalar);
    let c_rem = bn.g1_add(&limit_pt, &neg_spent_g);
    let c_rem_bytes: BytesN<64> = c_rem.to_bytes();

    let contract_xdr = contract.clone().to_xdr(env);
    let agent_xdr = agent.clone().to_xdr(env);
    let merchant_xdr = merchant.clone().to_xdr(env);

    // Bind every coefficient to the full public statement and canonical proof,
    // including the responses. No caller-provided randomness or ledger entropy.
    let mut transcript = Bytes::from_slice(env, b"SF_ZK_BATCH_V1");
    transcript.append(
        &(
            contract.clone(),
            agent.clone(),
            merchant.clone(),
            intent_hash.clone(),
            day,
            limit_commitment.clone(),
            new_spent_units,
            proof.clone(),
        )
            .to_xdr(env),
    );
    let seed = env.crypto().sha256(&transcript).to_bytes();
    let coefficient = |index: u32| {
        let mut input = Bytes::from_slice(env, &seed.to_array());
        input.append(&Bytes::from_slice(env, &index.to_be_bytes()));
        Bn254Fr::from_bytes(env.crypto().sha256(&input).to_bytes())
    };

    let mut points = Vec::new(env);
    let mut scalars = Vec::new(env);
    let zero = Bn254Fr::from_u256(U256::from_u32(env, 0));
    let mut h_scalar = zero.clone();
    let mut neg_g_scalar = zero.clone();

    for i in 0..width {
        let bp = match proof.bits.get(i) {
            Some(b) => b,
            None => return false,
        };
        let b_pt = match parse_g1_on_curve(env, &bp.bit_commit) {
            Some(p) => p,
            None => return false,
        };
        let a0_pt = match parse_g1_on_curve(env, &bp.a0) {
            Some(p) => p,
            None => return false,
        };
        let a1_pt = match parse_g1_on_curve(env, &bp.a1) {
            Some(p) => p,
            None => return false,
        };

        // SDK conversion reduces modulo r. Accept only the unique wire encoding.
        let c0 = Bn254Fr::from_bytes(bp.c0.clone());
        let s0 = Bn254Fr::from_bytes(bp.s0.clone());
        let s1 = Bn254Fr::from_bytes(bp.s1.clone());
        if c0.to_bytes() != bp.c0 || s0.to_bytes() != bp.s0 || s1.to_bytes() != bp.s1 {
            return false;
        }

        let e = compute_bit_challenge(
            env,
            &contract_xdr,
            &agent_xdr,
            &merchant_xdr,
            intent_hash,
            day,
            i,
            limit_commitment,
            &c_rem_bytes,
            &bp.bit_commit,
            &bp.a0,
            &bp.a1,
        );
        let c1 = bn.fr_sub(&e, &c0);

        // Add independently weighted residuals sH - A - cP for the two branches
        // to the reconstruction sum. P is B in branch 0 and B - G in branch 1.
        let u = coefficient(2 * i);
        let v = coefficient(2 * i + 1);
        if u == zero || v == zero {
            return false;
        }
        let vc1 = bn.fr_mul(&v, &c1);
        h_scalar = bn.fr_add(
            &h_scalar,
            &bn.fr_add(&bn.fr_mul(&u, &s0), &bn.fr_mul(&v, &s1)),
        );
        neg_g_scalar = bn.fr_sub(&neg_g_scalar, &vc1);
        let weight = Bn254Fr::from_u256(U256::from_u32(env, 1u32 << i));
        points.push_back(b_pt);
        scalars.push_back(bn.fr_sub(&weight, &bn.fr_add(&bn.fr_mul(&u, &c0), &vc1)));
        points.push_back(a0_pt);
        scalars.push_back(bn.fr_sub(&zero, &u));
        points.push_back(a1_pt);
        scalars.push_back(bn.fr_sub(&zero, &v));
    }

    points.push_back(h_gen);
    scalars.push_back(h_scalar);
    points.push_back(neg_g);
    scalars.push_back(neg_g_scalar);
    bn.g1_msm(points, scalars) == c_rem
}

// -------------------------------------------------------------------------
// Unit Tests (Native Soroban BN254 Prover + Full Contract Lifecycle)
// -------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger};

    const BN254_G_BYTES: [u8; 64] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02,
    ];

    fn det_scalar(env: &Env, seed: &[u8], tag: u32) -> Bn254Fr {
        let mut b = Bytes::from_slice(env, seed);
        b.append(&Bytes::from_slice(env, &tag.to_be_bytes()));
        let h: BytesN<32> = env.crypto().sha256(&b).into();
        Bn254Fr::from_bytes(h)
    }

    fn commit_budget_test(env: &Env, limit_units: u32, r_limit: &Bn254Fr) -> BytesN<64> {
        let bn = env.crypto().bn254();
        let g = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_G_BYTES));
        let h = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_H_BYTES));
        let v_scalar = Bn254Fr::from_u256(U256::from_u32(env, limit_units));
        let pt = bn.g1_add(&bn.g1_mul(&g, &v_scalar), &bn.g1_mul(&h, r_limit));
        pt.to_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_zk_proof_test(
        env: &Env,
        contract: &Address,
        agent: &Address,
        merchant: &Address,
        intent_hash: &BytesN<32>,
        day: u64,
        limit_units: u32,
        r_limit: &Bn254Fr,
        new_spent_units: u32,
        seed: &[u8],
    ) -> ZkRangeProof {
        let bn = env.crypto().bn254();
        let g = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_G_BYTES));
        let neg_g = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_NEG_G_BYTES));
        let h = Bn254G1Affine::from_bytes(BytesN::from_array(env, &BN254_H_BYTES));

        let limit_commit = commit_budget_test(env, limit_units, r_limit);
        let limit_pt = Bn254G1Affine::from_bytes(limit_commit.clone());
        let spent_scalar = Bn254Fr::from_u256(U256::from_u32(env, new_spent_units));
        let c_rem = bn.g1_add(&limit_pt, &bn.g1_mul(&neg_g, &spent_scalar));
        let c_rem_bytes = c_rem.to_bytes();

        let rem = limit_units - new_spent_units;

        // Solve r_11 so sum(2^i * r_i) == r_limit (mod r)
        let mut r_bits: Vec<Bn254Fr> = Vec::new(env);
        let mut weighted_sum = Bn254Fr::from_u256(U256::from_u32(env, 0));
        for i in 0..(ZK_BIT_WIDTH - 1) {
            let ri = det_scalar(env, seed, 100 + i);
            let w = Bn254Fr::from_u256(U256::from_u32(env, 1u32 << i));
            weighted_sum = bn.fr_add(&weighted_sum, &bn.fr_mul(&w, &ri));
            r_bits.push_back(ri);
        }
        let top_w = Bn254Fr::from_u256(U256::from_u32(env, 1u32 << (ZK_BIT_WIDTH - 1)));
        let r_last = bn.fr_mul(&bn.fr_sub(r_limit, &weighted_sum), &bn.fr_inv(&top_w));
        r_bits.push_back(r_last);

        let contract_xdr = contract.clone().to_xdr(env);
        let agent_xdr = agent.clone().to_xdr(env);
        let merchant_xdr = merchant.clone().to_xdr(env);

        let mut bits: Vec<ZkBitProof> = Vec::new(env);
        for i in 0..ZK_BIT_WIDTH {
            let b_i = (rem >> i) & 1;
            let ri = r_bits.get(i).unwrap();
            let b_pt = if b_i == 0 {
                bn.g1_mul(&h, &ri)
            } else {
                bn.g1_add(&g, &bn.g1_mul(&h, &ri))
            };
            let b_bytes = b_pt.to_bytes();
            let w_k = det_scalar(env, seed, 200 + i);

            let (a0_bytes, a1_bytes, c0, s0, s1) = if b_i == 0 {
                let c1 = det_scalar(env, seed, 300 + i);
                let s1 = det_scalar(env, seed, 400 + i);
                let a0_pt = bn.g1_mul(&h, &w_k);
                let b_minus_g = bn.g1_add(&b_pt, &neg_g);
                let a1_pt = bn.g1_add(&bn.g1_mul(&h, &s1), &(-bn.g1_mul(&b_minus_g, &c1)));
                let a0_b = a0_pt.to_bytes();
                let a1_b = a1_pt.to_bytes();
                let e = compute_bit_challenge(
                    env,
                    &contract_xdr,
                    &agent_xdr,
                    &merchant_xdr,
                    intent_hash,
                    day,
                    i,
                    &limit_commit,
                    &c_rem_bytes,
                    &b_bytes,
                    &a0_b,
                    &a1_b,
                );
                let c0 = bn.fr_sub(&e, &c1);
                let s0 = bn.fr_add(&w_k, &bn.fr_mul(&c0, &ri));
                (a0_b, a1_b, c0, s0, s1)
            } else {
                let c0 = det_scalar(env, seed, 300 + i);
                let s0 = det_scalar(env, seed, 400 + i);
                let a0_pt = bn.g1_add(&bn.g1_mul(&h, &s0), &(-bn.g1_mul(&b_pt, &c0)));
                let a1_pt = bn.g1_mul(&h, &w_k);
                let a0_b = a0_pt.to_bytes();
                let a1_b = a1_pt.to_bytes();
                let e = compute_bit_challenge(
                    env,
                    &contract_xdr,
                    &agent_xdr,
                    &merchant_xdr,
                    intent_hash,
                    day,
                    i,
                    &limit_commit,
                    &c_rem_bytes,
                    &b_bytes,
                    &a0_b,
                    &a1_b,
                );
                let c1 = bn.fr_sub(&e, &c0);
                let s1 = bn.fr_add(&w_k, &bn.fr_mul(&c1, &ri));
                (a0_b, a1_b, c0, s0, s1)
            };

            bits.push_back(ZkBitProof {
                bit_commit: b_bytes,
                a0: a0_bytes,
                a1: a1_bytes,
                c0: c0.to_bytes(),
                s0: s0.to_bytes(),
                s1: s1.to_bytes(),
            });
        }

        ZkRangeProof { bits }
    }

    fn setup_vault(
        env: &Env,
    ) -> (
        Address,
        SoroFenceZKBudgetClient<'_>,
        Address,
        Address,
        Address,
        token::Client<'_>,
    ) {
        env.mock_all_auths();
        env.ledger().with_mut(|l| {
            l.timestamp = 1_800_000_000;
            l.sequence_number = 100;
        });
        let owner = Address::generate(env);
        let agent = Address::generate(env);
        let merchant = Address::generate(env);
        let token_admin = Address::generate(env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        let sac_admin = token::StellarAssetClient::new(env, &token_id);
        let token_client = token::Client::new(env, &token_id);

        let contract_id = env.register(SoroFenceZKBudget, (&owner, &token_id));
        let client = SoroFenceZKBudgetClient::new(env, &contract_id);

        sac_admin.mint(&owner, &500_000_000); // 50 XLM
        client.deposit(&owner, &200_000_000); // 20 XLM into ZK vault

        (contract_id, client, owner, agent, merchant, token_client)
    }

    #[test]
    fn test_budget_accounting_preserves_unit_until_utc_rollover() {
        let env = Env::default();
        let (contract, client, _owner, agent, merchant, token) = setup_vault(&env);
        let day = env.ledger().timestamp() / DAY_SECONDS;
        let midnight = (day + 1) * DAY_SECONDS;
        env.ledger().with_mut(|l| l.timestamp = midnight - 1);
        let blinding = det_scalar(&env, b"unit-change", 1);
        let commitment = commit_budget_test(&env, 100, &blinding);
        let merchants = Vec::from_array(&env, [merchant.clone()]);
        client.register_zk_agent(&agent, &commitment, &500_000, &60, &merchants, &0);
        client.register_zk_agent(&agent, &commitment, &1_000_000, &60, &merchants, &0);

        let intent = BytesN::from_array(&env, &[0x31; 32]);
        let proof = build_zk_proof_test(
            &env,
            &contract,
            &agent,
            &merchant,
            &intent,
            day,
            100,
            &blinding,
            40,
            b"unit-day",
        );
        let receipt = client.spend_with_zk_proof(&agent, &merchant, &40, &intent, &proof);
        assert!(receipt.approved);
        assert_eq!(receipt.amount_stroops, 40_000_000);
        assert_eq!(token.balance(&merchant), receipt.amount_stroops);
        client.register_zk_agent(&agent, &commitment, &1_000_000, &50, &merchants, &0);
        assert_eq!(client.get_spent_today_units(&agent), 40);
        assert_eq!(
            client.try_register_zk_agent(&agent, &commitment, &500_000, &50, &merchants, &0),
            Err(Ok(Error::InvalidPolicy))
        );
        assert_eq!(
            client.get_zk_policy(&agent).unwrap().unit_stroops,
            1_000_000
        );
        assert_eq!(client.get_spent_today_units(&agent), 40);

        env.ledger().with_mut(|l| l.timestamp = midnight);
        assert_eq!(client.get_spent_today_units(&agent), 0);
        let next = client.register_zk_agent(&agent, &commitment, &500_000, &50, &merchants, &0);
        assert_eq!(next.unit_stroops, 500_000);
        assert_eq!(client.get_stats().total_spent_stroops, 40_000_000);
        assert_eq!(client.vault_balance(), 160_000_000);
    }

    #[test]
    fn test_budget_accounting_deposit_and_withdrawal_are_not_agent_spending() {
        let env = Env::default();
        let (_, client, owner, _, _, token) = setup_vault(&env);
        let initial = client.get_stats();
        assert_eq!(client.vault_balance(), 200_000_000);
        assert_eq!(token.balance(&owner), 300_000_000);
        client.withdraw(&owner, &50_000_000);
        assert_eq!(client.vault_balance(), 150_000_000);
        assert_eq!(token.balance(&owner), 350_000_000);
        assert_eq!(
            client.try_withdraw(&owner, &150_000_001),
            Err(Ok(Error::InsufficientVaultBalance))
        );
        client.withdraw(&owner, &150_000_000);
        assert_eq!(client.vault_balance(), 0);
        assert_eq!(token.balance(&owner), 500_000_000);
        assert_eq!(client.get_stats(), initial);
    }

    #[test]
    fn test_zk_generators_valid_on_bn254() {
        let env = Env::default();
        let bn = env.crypto().bn254();
        let g = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &BN254_G_BYTES));
        let neg_g = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &BN254_NEG_G_BYTES));
        let h = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &BN254_H_BYTES));
        assert!(bn.g1_is_on_curve(&g));
        assert!(bn.g1_is_on_curve(&neg_g));
        assert!(bn.g1_is_on_curve(&h));
        let zero = bn.g1_add(&g, &neg_g);
        assert_eq!(zero.to_bytes(), BytesN::from_array(&env, &[0u8; 64]));
    }

    #[test]
    fn test_zk_budget_full_lifecycle_and_overbudget_denial() {
        let env = Env::default();
        let (contract_id, client, _owner, agent, merchant, token_client) = setup_vault(&env);
        let day = env.ledger().timestamp() / DAY_SECONDS;

        // Hidden daily budget = 100 units (10.0 XLM at 0.1 XLM/unit)
        let r_limit = det_scalar(&env, b"secret-owner-blinding", 1);
        let limit_commit = commit_budget_test(&env, 100, &r_limit);

        let mut merchants = Vec::new(&env);
        merchants.push_back(merchant.clone());
        client.register_zk_agent(&agent, &limit_commit, &1_000_000, &60, &merchants, &0);

        // Spend 1: 40 units (4.0 XLM) -> APPROVED
        let intent1 = BytesN::from_array(&env, &[0x11; 32]);
        let p1 = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &intent1,
            day,
            100,
            &r_limit,
            40,
            b"p1",
        );
        let r1 = client.spend_with_zk_proof(&agent, &merchant, &40, &intent1, &p1);
        assert!(r1.approved);
        assert_eq!(r1.reason, ZkDenyReason::None);
        assert_eq!(r1.amount_stroops, 40_000_000);
        assert_eq!(r1.spent_today_units, 40);
        assert_eq!(token_client.balance(&merchant), 40_000_000);

        // Spend 2: 50 units (5.0 XLM, cumulative 9.0 XLM <= hidden 10.0 XLM) -> APPROVED
        let intent2 = BytesN::from_array(&env, &[0x22; 32]);
        let p2 = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &intent2,
            day,
            100,
            &r_limit,
            90,
            b"p2",
        );
        let r2 = client.spend_with_zk_proof(&agent, &merchant, &50, &intent2, &p2);
        assert!(r2.approved);
        assert_eq!(r2.spent_today_units, 90);
        assert_eq!(token_client.balance(&merchant), 90_000_000);

        // Attack: 20 units (cumulative 11.0 XLM > hidden 10.0 XLM) replaying p2 -> NON-SILENT DENY
        let intent_attack = BytesN::from_array(&env, &[0x33; 32]);
        let r_atk = client.spend_with_zk_proof(&agent, &merchant, &20, &intent_attack, &p2);
        assert!(!r_atk.approved);
        assert_eq!(r_atk.reason, ZkDenyReason::ZkProofInvalid);
        assert_eq!(r_atk.amount_stroops, 0);
        assert_eq!(token_client.balance(&merchant), 90_000_000);

        // Spend 3: exact remaining 10 units (cumulative 10.0 XLM, rem = 0) -> APPROVED
        let intent3 = BytesN::from_array(&env, &[0x44; 32]);
        let p3 = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &intent3,
            day,
            100,
            &r_limit,
            100,
            b"p3",
        );
        let r3 = client.spend_with_zk_proof(&agent, &merchant, &10, &intent3, &p3);
        assert!(r3.approved);
        assert_eq!(r3.spent_today_units, 100);
        assert_eq!(token_client.balance(&merchant), 100_000_000);

        let stats = client.get_stats();
        assert_eq!(stats.approved, 3);
        assert_eq!(stats.denied, 1);
        assert_eq!(stats.zk_proofs_verified, 3);
        assert_eq!(stats.total_spent_stroops, 100_000_000);
    }

    #[test]
    fn test_zk_off_curve_point_and_context_tamper_non_silent_deny() {
        let env = Env::default();
        let (contract_id, client, _owner, agent, merchant, token_client) = setup_vault(&env);
        let day = env.ledger().timestamp() / DAY_SECONDS;
        let other_merchant = Address::generate(&env);

        let r_limit = det_scalar(&env, b"secret-2", 7);
        let limit_commit = commit_budget_test(&env, 80, &r_limit);

        let mut merchants = Vec::new(&env);
        merchants.push_back(merchant.clone());
        merchants.push_back(other_merchant.clone());
        client.register_zk_agent(&agent, &limit_commit, &1_000_000, &50, &merchants, &0);

        let intent_a = BytesN::from_array(&env, &[0xAA; 32]);
        let intent_b = BytesN::from_array(&env, &[0xBB; 32]);
        let valid_p = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &intent_a,
            day,
            80,
            &r_limit,
            25,
            b"ctx",
        );

        // Wrong merchant -> ZkProofInvalid
        let r_m = client.spend_with_zk_proof(&agent, &other_merchant, &25, &intent_a, &valid_p);
        assert!(!r_m.approved);
        assert_eq!(r_m.reason, ZkDenyReason::ZkProofInvalid);

        // Tampered intent_hash -> ZkProofInvalid
        let r_i = client.spend_with_zk_proof(&agent, &merchant, &25, &intent_b, &valid_p);
        assert!(!r_i.approved);
        assert_eq!(r_i.reason, ZkDenyReason::ZkProofInvalid);

        // Off-curve forged G1 point -> ZkProofInvalid (never traps!)
        let mut bad_bits = valid_p.bits.clone();
        let mut b0 = bad_bits.get(0).unwrap();
        let mut raw = [0u8; 64];
        raw[0] = 0x01; // not on curve
        b0.bit_commit = BytesN::from_array(&env, &raw);
        bad_bits.set(0, b0);
        let forged = ZkRangeProof { bits: bad_bits };
        let r_f = client.spend_with_zk_proof(&agent, &merchant, &25, &intent_a, &forged);
        assert!(!r_f.approved);
        assert_eq!(r_f.reason, ZkDenyReason::ZkProofInvalid);
        assert_eq!(token_client.balance(&merchant), 0);
    }

    #[test]
    fn test_zk_policy_guards_pause_revoke_expiry_and_merchant() {
        let env = Env::default();
        let (contract_id, client, _owner, agent, merchant, _token_client) = setup_vault(&env);
        let day = env.ledger().timestamp() / DAY_SECONDS;
        let unlisted = Address::generate(&env);

        let r_limit = det_scalar(&env, b"secret-3", 9);
        let limit_commit = commit_budget_test(&env, 100, &r_limit);
        let mut merchants = Vec::new(&env);
        merchants.push_back(merchant.clone());
        client.register_zk_agent(
            &agent,
            &limit_commit,
            &1_000_000,
            &30,
            &merchants,
            &1_800_001_000,
        );

        let intent = BytesN::from_array(&env, &[0x55; 32]);
        let proof = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &intent,
            day,
            100,
            &r_limit,
            20,
            b"guard",
        );

        // Unlisted merchant
        let r1 = client.spend_with_zk_proof(&agent, &unlisted, &20, &intent, &proof);
        assert_eq!(r1.reason, ZkDenyReason::MerchantNotAllowed);

        // Exceeds per-tx unit cap
        let r2 = client.spend_with_zk_proof(&agent, &merchant, &31, &intent, &proof);
        assert_eq!(r2.reason, ZkDenyReason::ExceedsPerTxLimit);

        // Paused
        client.set_paused(&true);
        let r3 = client.spend_with_zk_proof(&agent, &merchant, &20, &intent, &proof);
        assert_eq!(r3.reason, ZkDenyReason::VaultPaused);
        client.set_paused(&false);

        // Revoked
        client.revoke_zk_agent(&agent);
        let r4 = client.spend_with_zk_proof(&agent, &merchant, &20, &intent, &proof);
        assert_eq!(r4.reason, ZkDenyReason::AgentRevoked);

        // A renewed policy includes its expiry second. The next second is expired.
        let expiry = env.ledger().timestamp() + 10;
        client.register_zk_agent(&agent, &limit_commit, &1_000_000, &30, &merchants, &expiry);
        env.ledger().with_mut(|l| l.timestamp = expiry);
        let at_expiry = client.spend_with_zk_proof(&agent, &merchant, &20, &intent, &proof);
        assert!(at_expiry.approved);
        let balance = client.vault_balance();
        assert_eq!(balance, 180_000_000);

        env.ledger().with_mut(|l| l.timestamp = expiry + 1);
        let expired = client.spend_with_zk_proof(&agent, &merchant, &20, &intent, &proof);
        assert_eq!(expired.reason, ZkDenyReason::PolicyExpired);
        assert!(!expired.approved);
        assert_eq!(expired.amount_stroops, 0);
        assert_eq!(expired.spent_today_units, 20);
        assert_eq!(client.vault_balance(), balance);
    }

    #[test]
    fn test_zk_intent_nullifier_blocks_same_intent_replay() {
        let env = Env::default();
        let (contract_id, client, _owner, agent, merchant, token_client) = setup_vault(&env);
        let day = env.ledger().timestamp() / DAY_SECONDS;
        let r_limit = det_scalar(&env, b"secret-replay", 11);
        let limit_commit = commit_budget_test(&env, 100, &r_limit);
        let mut merchants = Vec::new(&env);
        merchants.push_back(merchant.clone());
        client.register_zk_agent(&agent, &limit_commit, &1_000_000, &50, &merchants, &0);

        let same_intent = BytesN::from_array(&env, &[0x77; 32]);
        let p1 = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &same_intent,
            day,
            100,
            &r_limit,
            20,
            b"r1",
        );
        let ok1 = client.spend_with_zk_proof(&agent, &merchant, &20, &same_intent, &p1);
        assert!(ok1.approved);
        assert_eq!(token_client.balance(&merchant), 20_000_000);

        use soroban_sdk::testutils::storage::Persistent as _;
        let marker = compute_proof_nullifier(&env, &contract_id, &agent, &same_intent);
        env.as_contract(&contract_id, || {
            let store = env.storage().persistent();
            assert_eq!(store.get_ttl(&DataKey::DailyUnits(agent.clone())), 2 * DAY_IN_LEDGERS);
            assert_eq!(store.get_ttl(&DataKey::Nullifier(marker)), DAY_IN_LEDGERS);
            assert_eq!(store.get_ttl(&DataKey::ZkPolicy(agent.clone())), BUMP_TO);
        });

        // Even with a fresh proof for new_spent = 40, replaying the same intent_hash is blocked!
        let p2 = build_zk_proof_test(
            &env,
            &contract_id,
            &agent,
            &merchant,
            &same_intent,
            day,
            100,
            &r_limit,
            40,
            b"r2",
        );
        let replay = client.spend_with_zk_proof(&agent, &merchant, &20, &same_intent, &p2);
        assert!(!replay.approved);
        assert_eq!(replay.reason, ZkDenyReason::ZkProofReplayed);
        assert_eq!(token_client.balance(&merchant), 20_000_000);
    }
}
