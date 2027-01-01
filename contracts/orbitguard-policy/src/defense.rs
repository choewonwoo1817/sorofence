use super::*;
use crate::storage::bump_persistent;

/// Immediately quarantine an agent on-chain when a canary (honeypot) capability is touched.
#[allow(clippy::too_many_arguments)]
pub(super) fn trigger_canary_quarantine(
    env: &Env,
    cap_id: &BytesN<32>,
    agent: &Address,
    merchant: &Address,
    amount: i128,
    intent_hash: &BytesN<32>,
    now: u64,
    ledger: u32,
) {
    let canary_key = DataKey::Canary(cap_id.clone());
    if let Some(mut meta) = env
        .storage()
        .persistent()
        .get::<DataKey, CanaryMeta>(&canary_key)
    {
        meta.triggered = true;
        meta.triggered_at = now;
        meta.triggered_ledger = ledger;
        env.storage().persistent().set(&canary_key, &meta);
        bump_persistent(env, &canary_key);
    }

    // Zero-tolerance quarantine: trips even if circuit breaker threshold was 0.
    let cb_key = DataKey::CircuitBreaker(agent.clone());
    let mut state = load_circuit_breaker(env, agent);
    state.consecutive_denials = state.consecutive_denials.saturating_add(1);
    state.total_denials = state.total_denials.saturating_add(1);
    state.last_deny_reason = DenyReason::CanaryTriggered;
    state.quarantined = true;
    state.quarantined_at = now;
    env.storage().persistent().set(&cb_key, &state);
    bump_persistent(env, &cb_key);

    CanaryTrapTriggered {
        cap_id: cap_id.clone(),
        agent: agent.clone(),
        merchant: merchant.clone(),
        amount,
        intent_hash: intent_hash.clone(),
        quarantined_at: now,
        triggered_ledger: ledger,
    }
    .publish(env);
    AgentAutoQuarantined {
        agent: agent.clone(),
        consecutive_denials: state.consecutive_denials,
        last_reason: DenyReason::CanaryTriggered,
        quarantined_at: now,
    }
    .publish(env);

    // v10 Collective Immunity: atomically propagate verified Canary Trap hit across Stellar.
    // Only the owner's bound decoy may be reported. A caller-selected address,
    // even one absent from a public or Merkle allowlist, is not evidence against it.
    // and use `try_report_canary_signal` so unaccredited subscriber vaults never roll back local quarantine.
    let should_report_immune = match env
        .storage()
        .persistent()
        .get::<DataKey, Capability>(&DataKey::Capability(cap_id.clone()))
    {
        Some(cap) if cap.merchant == *merchant => true,
        _ => false,
    };
    if should_report_immune {
        if let Some(reg_addr) = env
            .storage()
            .instance()
            .get::<DataKey, Address>(&DataKey::ImmuneRegistry)
        {
            let client = ImmuneRegistryClient::new(env, &reg_addr);
            let self_vault = env.current_contract_address();
            let _ = client.try_report_canary_signal(
                &self_vault,
                merchant,
                &10u32,
                &(DenyReason::CanaryTriggered as u32),
                intent_hash,
            );
        }
    }
}

pub(super) fn is_immune_blocked(env: &Env, merchant: &Address) -> bool {
    match env
        .storage()
        .instance()
        .get::<DataKey, Address>(&DataKey::ImmuneRegistry)
    {
        Some(reg_addr) => ImmuneRegistryClient::new(env, &reg_addr).is_blocked(merchant),
        None => false,
    }
}

pub(super) fn validate_policy(env: &Env, policy: &Policy) -> Result<(), Error> {
    if policy.per_tx_limit <= 0 {
        return Err(Error::InvalidPolicy);
    }
    if policy.daily_limit < policy.per_tx_limit {
        return Err(Error::InvalidPolicy);
    }
    if policy.allowed_merchants.len() > MAX_MERCHANTS {
        return Err(Error::TooManyMerchants);
    }
    if policy.expires_at != 0 && policy.expires_at <= env.ledger().timestamp() {
        return Err(Error::InvalidPolicy);
    }
    Ok(())
}

pub(super) fn load_circuit_breaker(env: &Env, agent: &Address) -> CircuitBreakerState {
    env.storage()
        .persistent()
        .get(&DataKey::CircuitBreaker(agent.clone()))
        .unwrap_or(CircuitBreakerState {
            max_consecutive_denials: 0,
            consecutive_denials: 0,
            total_denials: 0,
            quarantined: false,
            quarantined_at: 0,
            last_deny_reason: DenyReason::None,
        })
}

pub(super) fn is_agent_quarantined(env: &Env, agent: &Address) -> bool {
    load_circuit_breaker(env, agent).quarantined
}

pub(super) fn record_circuit_breaker_denial(
    env: &Env,
    agent: &Address,
    reason: DenyReason,
    now: u64,
) -> bool {
    if matches!(
        reason,
        DenyReason::VaultPaused | DenyReason::AgentNotRegistered | DenyReason::AgentQuarantined
    ) {
        return false;
    }
    let key = DataKey::CircuitBreaker(agent.clone());
    let mut state: CircuitBreakerState = match env.storage().persistent().get(&key) {
        Some(s) => s,
        None => return false,
    };
    if state.max_consecutive_denials == 0 || state.quarantined {
        return false;
    }
    state.consecutive_denials = state.consecutive_denials.saturating_add(1);
    state.total_denials = state.total_denials.saturating_add(1);
    state.last_deny_reason = reason;
    let tripped = state.consecutive_denials >= state.max_consecutive_denials;
    if tripped {
        state.quarantined = true;
        state.quarantined_at = now;
    }
    env.storage().persistent().set(&key, &state);
    bump_persistent(env, &key);
    if tripped {
        AgentAutoQuarantined {
            agent: agent.clone(),
            consecutive_denials: state.consecutive_denials,
            last_reason: reason,
            quarantined_at: now,
        }
        .publish(env);
    }
    tripped
}

pub(super) fn reset_circuit_breaker_streak(env: &Env, agent: &Address) {
    let key = DataKey::CircuitBreaker(agent.clone());
    let mut state: CircuitBreakerState = match env.storage().persistent().get(&key) {
        Some(s) => s,
        None => return,
    };
    if state.consecutive_denials == 0 {
        bump_persistent(env, &key);
        return;
    }
    state.consecutive_denials = 0;
    env.storage().persistent().set(&key, &state);
    bump_persistent(env, &key);
}
