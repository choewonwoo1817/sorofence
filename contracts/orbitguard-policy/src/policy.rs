use super::*;
use crate::defense::is_agent_quarantined;
use crate::storage::{is_canary_cap, load_token};

/// Walk up the delegation lineage (bounded by `MAX_DELEGATION_DEPTH = 3`) to
/// check whether any ancestor capability has been revoked.
pub(super) fn has_revoked_ancestor(env: &Env, cap_id: &BytesN<32>) -> bool {
    lineage_denied(env, cap_id, None)
}

pub(super) fn agent_can_receive_delegation(env: &Env, agent: &Address) -> bool {
    let policy: Option<Policy> = env
        .storage()
        .persistent()
        .get(&DataKey::Policy(agent.clone()));
    policy.is_some_and(|p| {
        p.active && (p.expires_at == 0 || env.ledger().timestamp() <= p.expires_at)
    }) && !is_agent_quarantined(env, agent)
}

pub(super) fn lineage_denied(
    env: &Env,
    cap_id: &BytesN<32>,
    forbidden_agent: Option<&Address>,
) -> bool {
    let mut current = cap_id.clone();
    for _ in 0..MAX_DELEGATION_DEPTH {
        let meta: Option<DelegationMeta> = env
            .storage()
            .persistent()
            .get(&DataKey::DelegationMeta(current.clone()));
        let parent_id = match meta.and_then(|m| m.parent_cap_id) {
            Some(id) => id,
            None => return false,
        };
        let parent: Option<Capability> = env
            .storage()
            .persistent()
            .get(&DataKey::Capability(parent_id.clone()));
        match parent {
            Some(p)
                if !p.active
                    || !agent_can_receive_delegation(env, &p.agent)
                    || forbidden_agent.is_some_and(|agent| *agent == p.agent) =>
            {
                return true
            }
            None => return true,
            Some(_) => current = parent_id,
        }
    }
    false
}

/// Load the stored policy and daily-spend bucket for `agent`, then apply the rules.
pub(super) fn evaluate(
    env: &Env,
    paused: bool,
    vault_balance: i128,
    now: u64,
    agent: &Address,
    merchant: &Address,
    amount: i128,
) -> SpendReceipt {
    let policy: Option<Policy> = env
        .storage()
        .persistent()
        .get(&DataKey::Policy(agent.clone()));
    let stored: Option<DailySpend> = env
        .storage()
        .persistent()
        .get(&DataKey::DailySpend(agent.clone()));
    let (spent_day, spent_today) = match stored {
        Some(d) => (d.day, d.spent),
        None => (0, 0),
    };
    let quarantined = is_agent_quarantined(env, agent);
    evaluate_rules_with_quarantine(
        paused,
        policy,
        spent_day,
        spent_today,
        vault_balance,
        now,
        merchant,
        amount,
        quarantined,
    )
}

/// The pure decision function shared by `spend`, `preview_spend` and
/// `evaluate_hypothetical`.
///
/// Check precedence (the first failing check decides the reason):
/// 1. vault paused
/// 2. agent not registered
/// 3. agent revoked (`active == false`)
/// 3b. agent autonomously quarantined by circuit breaker (`quarantined == true`)
/// 4. policy expired (`expires_at != 0 && now > expires_at`)
/// 5. merchant not in allowlist
/// 6. amount > per-transaction limit
/// 7. amount + spent today > daily limit (also on overflow)
/// 8. vault balance < amount
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_rules(
    paused: bool,
    policy: Option<Policy>,
    spent_day: u64,
    spent_today: i128,
    vault_balance: i128,
    now: u64,
    merchant: &Address,
    amount: i128,
) -> SpendReceipt {
    evaluate_rules_with_quarantine(
        paused,
        policy,
        spent_day,
        spent_today,
        vault_balance,
        now,
        merchant,
        amount,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_rules_with_quarantine(
    paused: bool,
    policy: Option<Policy>,
    spent_day: u64,
    spent_today: i128,
    vault_balance: i128,
    now: u64,
    merchant: &Address,
    amount: i128,
    quarantined: bool,
) -> SpendReceipt {
    evaluate_rules_core(
        paused,
        policy,
        spent_day,
        spent_today,
        vault_balance,
        now,
        merchant,
        amount,
        quarantined,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_rules_core(
    paused: bool,
    policy: Option<Policy>,
    spent_day: u64,
    spent_today: i128,
    vault_balance: i128,
    now: u64,
    merchant: &Address,
    amount: i128,
    quarantined: bool,
    merkle_override: Option<bool>,
) -> SpendReceipt {
    let today = now / DAY_SECONDS;
    if paused {
        return SpendReceipt {
            approved: false,
            reason: DenyReason::VaultPaused,
            spent_today: 0,
            daily_remaining: 0,
            day: today,
        };
    }

    let policy: Policy = match policy {
        Some(p) => p,
        None => {
            return SpendReceipt {
                approved: false,
                reason: DenyReason::AgentNotRegistered,
                spent_today: 0,
                daily_remaining: 0,
                day: today,
            }
        }
    };

    let spent_today = if spent_day == today { spent_today } else { 0 };
    let remaining = remaining_of(policy.daily_limit, spent_today);

    let deny = |reason: DenyReason| SpendReceipt {
        approved: false,
        reason,
        spent_today,
        daily_remaining: remaining,
        day: today,
    };

    if !policy.active {
        return deny(DenyReason::AgentRevoked);
    }
    if quarantined {
        return deny(DenyReason::AgentQuarantined);
    }
    if policy.expires_at != 0 && now > policy.expires_at {
        return deny(DenyReason::PolicyExpired);
    }
    match merkle_override {
        Some(true) => {}
        Some(false) => return deny(DenyReason::MerkleProofInvalid),
        None => {
            if !policy.allowed_merchants.contains(merchant) {
                return deny(DenyReason::MerchantNotAllowed);
            }
        }
    }
    if amount > policy.per_tx_limit {
        return deny(DenyReason::AmountExceedsPerTx);
    }
    let projected = match spent_today.checked_add(amount) {
        Some(v) => v,
        None => return deny(DenyReason::AmountExceedsDailyLimit),
    };
    if projected > policy.daily_limit {
        return deny(DenyReason::AmountExceedsDailyLimit);
    }
    if vault_balance < amount {
        return deny(DenyReason::VaultInsufficient);
    }

    SpendReceipt {
        approved: true,
        reason: DenyReason::None,
        spent_today: projected,
        daily_remaining: remaining_of(policy.daily_limit, projected),
        day: today,
    }
}

pub(super) fn deny_preserving_bucket(
    env: &Env,
    agent: &Address,
    now: u64,
    reason: DenyReason,
) -> SpendReceipt {
    let today = now / DAY_SECONDS;
    let policy: Option<Policy> = env
        .storage()
        .persistent()
        .get(&DataKey::Policy(agent.clone()));
    let stored: Option<DailySpend> = env
        .storage()
        .persistent()
        .get(&DataKey::DailySpend(agent.clone()));
    let (spent_day, spent_raw) = match stored {
        Some(d) => (d.day, d.spent),
        None => (0, 0),
    };
    let spent_today = if spent_day == today { spent_raw } else { 0 };
    let daily_limit = match policy {
        Some(p) => p.daily_limit,
        None => 0,
    };
    SpendReceipt {
        approved: false,
        reason,
        spent_today,
        daily_remaining: remaining_of(daily_limit, spent_today),
        day: today,
    }
}

/// Load the policy, daily bucket, capability and nullifier state for a
/// capability spend, then apply the pure capability rules.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_capability(
    env: &Env,
    paused: bool,
    vault_balance: i128,
    now: u64,
    ledger: u32,
    agent: &Address,
    merchant: &Address,
    amount: i128,
    cap_id: &BytesN<32>,
    intent_hash: &BytesN<32>,
) -> (SpendReceipt, u32) {
    let policy: Option<Policy> = env
        .storage()
        .persistent()
        .get(&DataKey::Policy(agent.clone()));
    let stored: Option<DailySpend> = env
        .storage()
        .persistent()
        .get(&DataKey::DailySpend(agent.clone()));
    let (spent_day, spent_today) = match stored {
        Some(d) => (d.day, d.spent),
        None => (0, 0),
    };
    let capability: Option<Capability> = env
        .storage()
        .persistent()
        .get(&DataKey::Capability(cap_id.clone()));
    let expiry_ledger = capability.as_ref().map_or(0, |cap| cap.expiry_ledger);
    let consumed = env
        .storage()
        .persistent()
        .has(&DataKey::Nullifier(cap_id.clone()));
    let vault_token = load_token(env);
    let quarantined = is_agent_quarantined(env, agent);
    let parent_revoked = has_revoked_ancestor(env, cap_id);
    let is_canary = is_canary_cap(env, cap_id);
    let receipt = evaluate_capability_rules(
        paused,
        policy,
        spent_day,
        spent_today,
        vault_balance,
        now,
        ledger,
        &vault_token,
        agent,
        merchant,
        amount,
        capability,
        consumed,
        intent_hash,
        quarantined,
        parent_revoked,
        is_canary,
    );
    // This legacy capability API carries no Merkle proof. Keep canary priority,
    // but never let a populated public list bypass an installed private root.
    let receipt = if (receipt.approved || receipt.reason == DenyReason::MerchantNotAllowed)
        && env
            .storage()
            .persistent()
            .has(&DataKey::MerchantMerkleRoot(agent.clone()))
    {
        deny_preserving_bucket(env, agent, now, DenyReason::MerkleProofInvalid)
    } else {
        receipt
    };
    (receipt, expiry_ledger)
}

/// Pure decision function for capability spends. Mirrors
/// `sorofence_core.capability.evaluate_capability_rules` and is held to it by
/// `shared/capability_parity_vectors.json`.
///
/// Precedence:
/// 1. vault paused
/// 2. agent not registered / revoked / autonomously quarantined / policy expired
/// 3. capability missing / revoked / ancestor revoked / agent mismatch
/// 4. expired / canary / merchant mismatch / token mismatch / consumed / intent mismatch
/// 5. amount > capability max_amount
/// 6. base policy: allowlist, per-tx limit, daily limit, vault balance
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_capability_rules(
    paused: bool,
    policy: Option<Policy>,
    spent_day: u64,
    spent_today: i128,
    vault_balance: i128,
    now: u64,
    ledger: u32,
    vault_token: &Address,
    agent: &Address,
    merchant: &Address,
    amount: i128,
    capability: Option<Capability>,
    nullifier_consumed: bool,
    intent_hash: &BytesN<32>,
    quarantined: bool,
    parent_revoked: bool,
    is_canary: bool,
) -> SpendReceipt {
    let today = now / DAY_SECONDS;
    if paused {
        return SpendReceipt {
            approved: false,
            reason: DenyReason::VaultPaused,
            spent_today: 0,
            daily_remaining: 0,
            day: today,
        };
    }

    let policy: Policy = match policy {
        Some(p) => p,
        None => {
            return SpendReceipt {
                approved: false,
                reason: DenyReason::AgentNotRegistered,
                spent_today: 0,
                daily_remaining: 0,
                day: today,
            }
        }
    };

    let spent_today = if spent_day == today { spent_today } else { 0 };
    let remaining = remaining_of(policy.daily_limit, spent_today);

    let deny = |reason: DenyReason| SpendReceipt {
        approved: false,
        reason,
        spent_today,
        daily_remaining: remaining,
        day: today,
    };

    if !policy.active {
        return deny(DenyReason::AgentRevoked);
    }
    if quarantined {
        return deny(DenyReason::AgentQuarantined);
    }
    if policy.expires_at != 0 && now > policy.expires_at {
        return deny(DenyReason::PolicyExpired);
    }
    let capability: Capability = match capability {
        Some(c) => c,
        None => return deny(DenyReason::CapabilityNotFound),
    };
    if !capability.active {
        return deny(DenyReason::CapabilityRevoked);
    }
    if parent_revoked {
        return deny(DenyReason::CapabilityParentRevoked);
    }
    if capability.agent != *agent {
        return deny(DenyReason::CapabilityAgentMismatch);
    }
    if ledger > capability.expiry_ledger {
        return deny(DenyReason::CapabilityExpired);
    }
    if is_canary {
        return deny(DenyReason::CanaryTriggered);
    }
    if capability.merchant != *merchant {
        return deny(DenyReason::CapabilityMerchantMismatch);
    }
    if capability.token != *vault_token {
        return deny(DenyReason::CapabilityTokenMismatch);
    }
    if nullifier_consumed {
        return deny(DenyReason::CapabilityReplayed);
    }
    if capability.intent_hash != *intent_hash {
        return deny(DenyReason::IntentMismatch);
    }
    if amount > capability.max_amount {
        return deny(DenyReason::CapabilityAmountExceeds);
    }
    if !policy.allowed_merchants.contains(merchant) {
        return deny(DenyReason::MerchantNotAllowed);
    }
    if amount > policy.per_tx_limit {
        return deny(DenyReason::AmountExceedsPerTx);
    }
    let projected = match spent_today.checked_add(amount) {
        Some(v) => v,
        None => return deny(DenyReason::AmountExceedsDailyLimit),
    };
    if projected > policy.daily_limit {
        return deny(DenyReason::AmountExceedsDailyLimit);
    }
    if vault_balance < amount {
        return deny(DenyReason::VaultInsufficient);
    }

    SpendReceipt {
        approved: true,
        reason: DenyReason::None,
        spent_today: projected,
        daily_remaining: remaining_of(policy.daily_limit, projected),
        day: today,
    }
}

/// Remaining daily allowance, never negative (a tightened policy can leave a
/// stored spend bucket above the new daily limit).
pub(super) fn remaining_of(daily_limit: i128, spent: i128) -> i128 {
    let remaining = daily_limit.saturating_sub(spent);
    if remaining < 0 {
        0
    } else {
        remaining
    }
}
