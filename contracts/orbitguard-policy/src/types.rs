use super::*;

/// Storage keys. One typed enum for the whole contract, so two keys can never
/// silently collide (the enum name is not part of the serialized key).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    /// Vault owner (instance storage).
    Owner,
    /// SEP-41 / SAC token address the vault holds (instance storage).
    Token,
    /// Global kill switch (instance storage).
    Paused,
    /// Lifetime vault counters (instance storage).
    Stats,
    /// Bounded list of registered agent addresses (instance storage).
    Agents,
    /// Per-agent policy (persistent storage).
    Policy(Address),
    /// Per-agent daily spend bucket (persistent storage).
    DailySpend(Address),
    /// Single-use intent-bound capability keyed by `cap_id` (persistent storage).
    Capability(BytesN<32>),
    /// Nonce nullifier keyed by `cap_id`; its presence marks the capability consumed (persistent storage).
    Nullifier(BytesN<32>),
    /// Per-agent autonomous circuit breaker state (persistent storage).
    CircuitBreaker(Address),
    /// Per-capability A2A sub-delegation lineage & budget conservation metadata (persistent storage).
    DelegationMeta(BytesN<32>),
    /// On-chain canary/honeypot trap metadata keyed by decoy `cap_id` (persistent storage).
    Canary(BytesN<32>),
    /// O(1) rolling cryptographic SHA-256 audit hash-chain head (instance storage).
    AuditChain,
    /// Optional emergency guardian address: may pause or quarantine, never withdraw/unpause (instance storage).
    Guardian,
    /// Upgrade timelock delay in ledgers (`0` = immediate; `> 0` requires schedule + wait + execute).
    UpgradeTimelockDelay,
    /// Currently scheduled timelocked WASM upgrade, if any (instance storage).
    PendingUpgrade,
    /// O(1) 32-byte SHA-256 Merkle root of a private merchant allowlist (persistent storage, v8).
    MerchantMerkleRoot(Address),
    /// Tier-2 out-of-band semantic firewall Ed25519 co-signer config (persistent storage, v8).
    Cosigner(Address),
    /// Optional SoroFenceImmuneRegistry contract address for 1-ledger cross-vault collective immunity (v10).
    ImmuneRegistry,
    /// Separate single-use nullifier namespace for Tier-2 co-sign digests (prevents collision with `cap_id`).
    CosignNullifier(BytesN<32>),
}

#[soroban_sdk::contractclient(name = "ImmuneRegistryClient")]
pub trait ImmuneRegistryInterface {
    fn is_blocked(env: Env, target: Address) -> bool;
    fn report_canary_signal(
        env: Env,
        reporter_vault: Address,
        target: Address,
        severity: u32,
        reason_code: u32,
        evidence_hash: BytesN<32>,
    ) -> bool;
}

/// Tier-2 out-of-band semantic firewall co-signer policy for one agent (v8).
///
/// Spends `<= fast_lane_limit` execute autonomously (Tier 1). Spends `> fast_lane_limit`
/// require a fresh, single-use Ed25519 signature from `pubkey` over `SF_COSIGN_V1`
/// binding `(contract, agent, merchant, amount, intent_hash, expiry_ledger)`.
/// This setting applies to ordinary and guarded spends. Single-use capability
/// payments use the separately registered grant and the base policy.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CosignerConfig {
    pub pubkey: BytesN<32>,
    pub fast_lane_limit: i128,
    pub enabled: bool,
}

/// On-chain canary (honeypot) trap state for a decoy capability (v7).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryMeta {
    pub agent: Address,
    pub triggered: bool,
    pub triggered_at: u64,
    pub triggered_ledger: u32,
}

/// O(1) constant-size rolling SHA-256 audit hash-chain head (v7).
///
/// Every spend decision, denial, canary trap hit, quarantine event, delegation,
/// and guardian emergency action advances `seq` and chains `head = SHA256(preimage)`.
/// A reader can recompute the head from the ordered events and compare it
/// with an independently retrieved on-chain head.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditChainHead {
    pub seq: u64,
    pub head: BytesN<32>,
    pub last_ledger: u32,
    pub last_timestamp: u64,
}

/// Scheduled contract upgrade waiting for its timelock to elapse (v7).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingUpgrade {
    pub wasm_hash: BytesN<32>,
    pub scheduled_at_ledger: u32,
    pub execute_after_ledger: u32,
}

/// Autonomous on-chain circuit breaker state for one agent.
///
/// Uniquely enabled by SoroFence's non-silent deny trail: because denied spends
/// commit `Ok(SpendReceipt)` instead of reverting, the contract tracks consecutive
/// policy/capability denials on-chain and automatically quarantines a probing or
/// prompt-injected agent with zero off-chain watcher.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CircuitBreakerState {
    /// Consecutive denials that trip autonomous quarantine (`0` = disabled).
    pub max_consecutive_denials: u32,
    /// Current consecutive denial streak (resets to `0` on an approved spend).
    pub consecutive_denials: u32,
    /// Lifetime denials recorded while the circuit breaker is configured.
    pub total_denials: u32,
    /// True once autonomous quarantine has tripped; blocks all spends until owner clears it.
    pub quarantined: bool,
    /// Ledger timestamp when quarantine tripped (`0` when not quarantined).
    pub quarantined_at: u64,
    /// Most recent deny reason that incremented the streak.
    pub last_deny_reason: DenyReason,
}

/// Lineage and budget-conservation metadata for A2A capability sub-delegation.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationMeta {
    /// Parent capability ID (`None` for owner-minted root capabilities).
    pub parent_cap_id: Option<BytesN<32>>,
    /// Delegation depth (`0` for root, `parent.depth + 1` for child).
    pub depth: u32,
    /// Maximum allowed delegation depth granted by the owner (`0` = non-delegatable).
    pub max_depth: u32,
    /// Cumulative budget carved out to child sub-agents from this capability.
    pub delegated_amount: i128,
}

/// Owner-registered, single-use, intent-bound authorization for one payment.
///
/// `cap_id` is the storage key (and the nullifier identity); it is not repeated
/// inside the struct. `intent_hash` is the SHA-256 of the canonical intent JSON
/// (see `sorofence_core/intent.py`) binding merchant, resource, action, qty,
/// max unit price, currency and task id.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capability {
    /// Agent allowed to redeem this capability (must call `spend_with_capability`).
    pub agent: Address,
    /// Merchant this capability may pay.
    pub merchant: Address,
    /// Token address this capability is denominated in (must equal the vault token).
    pub token: Address,
    /// Maximum amount for this single redemption (token base units).
    pub max_amount: i128,
    /// Last ledger sequence at which the capability can be redeemed (inclusive).
    pub expiry_ledger: u32,
    /// SHA-256 commitment to the exact authorized intent payload.
    pub intent_hash: BytesN<32>,
    /// Owner revocation flag; a revoked capability keeps its record for auditability.
    pub active: bool,
}

/// Nullifier record written when a capability is redeemed (single-use proof).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumedNullifier {
    /// Ledger sequence in which the capability was consumed.
    pub consumed_ledger: u32,
    /// Ledger timestamp (seconds) at consumption.
    pub consumed_at: u64,
}

/// Human-defined spending policy for one AI agent.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Revoked agents keep their record for auditability; `active = false` denies all spends.
    pub active: bool,
    /// Maximum amount for a single `spend` call (token base units).
    pub per_tx_limit: i128,
    /// Maximum amount per UTC day across all `spend` calls (token base units).
    pub daily_limit: i128,
    /// Only these merchant addresses can be paid.
    pub allowed_merchants: Vec<Address>,
    /// Unix timestamp (seconds) after which the policy expires. `0` means never.
    pub expires_at: u64,
}

/// Daily spend bucket for one agent. A bucket from an earlier day is treated as zero.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DailySpend {
    /// UTC day number (`timestamp / DAY_SECONDS`) the `spent` value belongs to.
    pub day: u64,
    /// Amount already spent during `day`.
    pub spent: i128,
}

/// Lifetime counters for the vault.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stats {
    pub approved_count: u32,
    pub denied_count: u32,
    pub total_spent: i128,
    pub total_deposited: i128,
    pub total_withdrawn: i128,
}

/// Public vault configuration.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub owner: Address,
    pub token: Address,
    pub paused: bool,
}

/// Why a spend was denied. `None` is only used on an approved receipt.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DenyReason {
    None = 0,
    VaultPaused = 1,
    AgentNotRegistered = 2,
    AgentRevoked = 3,
    PolicyExpired = 4,
    MerchantNotAllowed = 5,
    AmountExceedsPerTx = 6,
    AmountExceedsDailyLimit = 7,
    VaultInsufficient = 8,
    CapabilityNotFound = 9,
    CapabilityRevoked = 10,
    CapabilityExpired = 11,
    CapabilityReplayed = 12,
    IntentMismatch = 13,
    CapabilityAgentMismatch = 14,
    CapabilityMerchantMismatch = 15,
    CapabilityTokenMismatch = 16,
    CapabilityAmountExceeds = 17,
    AgentQuarantined = 18,
    CapabilityParentRevoked = 19,
    CanaryTriggered = 20,
    MerkleProofInvalid = 21,
    CosignerRequired = 22,
    CosignerExpired = 23,
    CosignerReplayed = 24,
    ImmuneBlocked = 25,
}

/// Result of a spend attempt or preflight simulation.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendReceipt {
    pub approved: bool,
    pub reason: DenyReason,
    /// Amount spent today after this decision (unchanged when denied).
    pub spent_today: i128,
    /// Remaining daily allowance after this decision (unchanged when denied).
    pub daily_remaining: i128,
    /// UTC day number the receipt applies to.
    pub day: u64,
}

/// Errors for malformed arguments and invalid state transitions.
/// Policy rejections on `spend` are **not** errors — they return `Ok(SpendReceipt { approved: false, .. })`
/// so the denial is recorded on-chain. Error codes are public ABI: never renumber them.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    InvalidAmount = 1,
    InvalidPolicy = 2,
    AgentAlreadyRegistered = 3,
    AgentNotFound = 4,
    TooManyAgents = 5,
    TooManyMerchants = 6,
    InsufficientVaultBalance = 7,
    Overflow = 8,
    NotInitialized = 9,
    InvalidCapability = 10,
    CapabilityAlreadyExists = 11,
    CapabilityNotFound = 12,
    DelegationNotAllowed = 13,
    DelegationDepthExceeded = 14,
    DelegationExceedsParent = 15,
    SelfDelegationNotAllowed = 16,
    CanaryDelegationForbidden = 17,
    GuardianNotAuthorized = 18,
    UpgradeTimelockActive = 19,
    NoPendingUpgrade = 20,
    UpgradeTimelockNotElapsed = 21,
    InvalidTimelockDelay = 22,
}
