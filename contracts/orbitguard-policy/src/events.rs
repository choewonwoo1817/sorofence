use super::*;

#[contractevent]
pub struct AgentRegistered {
    #[topic]
    pub agent: Address,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
    pub expires_at: u64,
}

#[contractevent]
pub struct PolicyUpdated {
    #[topic]
    pub agent: Address,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
    pub expires_at: u64,
    pub active: bool,
}

#[contractevent]
pub struct AgentRevoked {
    #[topic]
    pub agent: Address,
}

#[contractevent]
pub struct VaultPausedChanged {
    pub paused: bool,
}

#[contractevent]
pub struct Deposited {
    #[topic]
    pub from: Address,
    pub amount: i128,
    pub vault_balance: i128,
}

#[contractevent]
pub struct Withdrawn {
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub vault_balance: i128,
}

#[contractevent]
pub struct SpendApproved {
    #[topic]
    pub agent: Address,
    #[topic]
    pub merchant: Address,
    pub amount: i128,
    pub spent_today: i128,
    pub daily_remaining: i128,
}

#[contractevent]
pub struct SpendDenied {
    #[topic]
    pub agent: Address,
    #[topic]
    pub merchant: Address,
    pub amount: i128,
    pub reason: DenyReason,
}

#[contractevent]
pub struct CapabilityRegistered {
    #[topic]
    pub cap_id: BytesN<32>,
    #[topic]
    pub agent: Address,
    pub merchant: Address,
    pub max_amount: i128,
    pub expiry_ledger: u32,
    pub intent_hash: BytesN<32>,
}

#[contractevent]
pub struct CapabilityRevoked {
    #[topic]
    pub cap_id: BytesN<32>,
    #[topic]
    pub agent: Address,
}

#[contractevent]
pub struct CapabilitySpent {
    #[topic]
    pub agent: Address,
    #[topic]
    pub cap_id: BytesN<32>,
    pub merchant: Address,
    pub amount: i128,
    pub intent_hash: BytesN<32>,
    pub consumed_ledger: u32,
    pub spent_today: i128,
    pub daily_remaining: i128,
}

#[contractevent]
pub struct CapabilityDenied {
    #[topic]
    pub agent: Address,
    #[topic]
    pub cap_id: BytesN<32>,
    pub merchant: Address,
    pub amount: i128,
    pub reason: DenyReason,
    pub intent_hash: BytesN<32>,
}

#[contractevent]
pub struct CircuitBreakerConfigured {
    #[topic]
    pub agent: Address,
    pub max_consecutive_denials: u32,
}

#[contractevent]
pub struct AgentAutoQuarantined {
    #[topic]
    pub agent: Address,
    pub consecutive_denials: u32,
    pub last_reason: DenyReason,
    pub quarantined_at: u64,
}

#[contractevent]
pub struct AgentQuarantineCleared {
    #[topic]
    pub agent: Address,
}

#[contractevent]
pub struct CapabilityDelegationEnabled {
    #[topic]
    pub cap_id: BytesN<32>,
    pub max_depth: u32,
}

#[contractevent]
pub struct CapabilityDelegated {
    #[topic]
    pub parent_cap_id: BytesN<32>,
    #[topic]
    pub child_cap_id: BytesN<32>,
    pub parent_agent: Address,
    pub sub_agent: Address,
    pub merchant: Address,
    pub child_max_amount: i128,
    pub parent_remaining_amount: i128,
    pub child_expiry_ledger: u32,
    pub depth: u32,
    pub child_intent_hash: BytesN<32>,
}

#[contractevent]
pub struct CanaryCapabilityRegistered {
    #[topic]
    pub cap_id: BytesN<32>,
    #[topic]
    pub agent: Address,
    pub merchant: Address,
    pub max_amount: i128,
    pub expiry_ledger: u32,
    pub intent_hash: BytesN<32>,
}

#[contractevent]
pub struct CanaryTrapTriggered {
    #[topic]
    pub cap_id: BytesN<32>,
    #[topic]
    pub agent: Address,
    pub merchant: Address,
    pub amount: i128,
    pub intent_hash: BytesN<32>,
    pub quarantined_at: u64,
    pub triggered_ledger: u32,
}

#[contractevent]
pub struct AuditChainAdvanced {
    #[topic]
    pub seq: u64,
    pub prev_head: BytesN<32>,
    pub new_head: BytesN<32>,
    pub event_kind: u32,
    pub reason: DenyReason,
    pub amount: i128,
    pub cap_id: BytesN<32>,
    pub agent: Address,
    pub merchant: Address,
    pub ledger: u32,
    pub timestamp: u64,
}

#[contractevent]
pub struct GuardianUpdated {
    pub guardian: Option<Address>,
}

#[contractevent]
pub struct GuardianActionExecuted {
    #[topic]
    pub guardian: Address,
    pub action: u32,
    pub target: Address,
}

#[contractevent]
pub struct UpgradeTimelockConfigured {
    pub delay_ledgers: u32,
}

#[contractevent]
pub struct UpgradeScheduled {
    pub wasm_hash: BytesN<32>,
    pub scheduled_at_ledger: u32,
    pub execute_after_ledger: u32,
}

#[contractevent]
pub struct UpgradeCancelled {
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
pub struct UpgradeExecuted {
    pub wasm_hash: BytesN<32>,
    pub executed_at_ledger: u32,
}

#[contractevent]
pub struct MerchantMerkleRootUpdated {
    #[topic]
    pub agent: Address,
    pub has_root: bool,
    pub root: BytesN<32>,
}

#[contractevent]
pub struct CosignerConfigured {
    #[topic]
    pub agent: Address,
    pub pubkey: BytesN<32>,
    pub fast_lane_limit: i128,
    pub enabled: bool,
}
