use super::*;
use crate::audit::advance_audit_chain;
use crate::cosign::{compute_cosign_digest_internal, load_cosigner, requires_cosigner};
use crate::defense::{
    is_agent_quarantined, is_immune_blocked, record_circuit_breaker_denial,
    reset_circuit_breaker_streak, trigger_canary_quarantine,
};
use crate::merkle::verify_merkle_internal;
use crate::policy::{
    deny_preserving_bucket, evaluate, evaluate_capability, evaluate_rules, evaluate_rules_core,
};
use crate::storage::{
    bump_daily_spend, bump_grant, bump_instance, bump_persistent, load_paused, read_stats,
    token_client,
};

#[contractimpl]
impl OrbitGuardPolicy {
    // ---------------------------------------------------------------------
    // Agent operations
    // ---------------------------------------------------------------------

    /// Spend `amount` from the vault to `merchant` on behalf of `agent`.
    ///
    /// `agent` must authorize this exact call. The policy is evaluated atomically:
    /// the token transfer only happens when every check passes. A denied spend is
    /// still a successful transaction: the denial is counted, a [`SpendDenied`] event
    /// is published and the receipt says why. Malformed input (non-positive amount)
    /// returns an `Err` and changes nothing.
    pub fn spend(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
    ) -> Result<SpendReceipt, Error> {
        agent.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }

        let paused = load_paused(&env);
        let token = token_client(&env);
        let contract = env.current_contract_address();
        let vault_balance = token.balance(&contract);
        let now = env.ledger().timestamp();
        let mut receipt = evaluate(&env, paused, vault_balance, now, &agent, &merchant, amount);
        if receipt.approved && is_immune_blocked(&env, &merchant) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::ImmuneBlocked);
        } else if (receipt.approved || receipt.reason == DenyReason::MerchantNotAllowed)
            && env
                .storage()
                .persistent()
                .has(&DataKey::MerchantMerkleRoot(agent.clone()))
        {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::MerkleProofInvalid);
        } else if receipt.approved && requires_cosigner(&env, &agent, amount) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::CosignerRequired);
        }

        let zero_cap = BytesN::from_array(&env, &[0u8; 32]);
        let mut stats = read_stats(&env);
        if !receipt.approved {
            stats.denied_count = stats.denied_count.checked_add(1).ok_or(Error::Overflow)?;
            env.storage().instance().set(&DataKey::Stats, &stats);
            bump_instance(&env);
            let tripped = record_circuit_breaker_denial(&env, &agent, receipt.reason, now);
            advance_audit_chain(
                &env,
                if tripped {
                    AUDIT_KIND_AUTO_QUARANTINED
                } else {
                    AUDIT_KIND_SPEND_DENIED
                },
                receipt.reason,
                amount,
                &zero_cap,
                &agent,
                &merchant,
            )?;
            SpendDenied {
                agent,
                merchant,
                amount,
                reason: receipt.reason,
            }
            .publish(&env);
            return Ok(receipt);
        }

        // Checks passed: persist the spend, update counters, then move the tokens.
        // State is written before the external token call; if the transfer fails the
        // whole invocation reverts, so the ledger stays consistent either way.
        reset_circuit_breaker_streak(&env, &agent);
        let day_key = DataKey::DailySpend(agent.clone());
        env.storage().persistent().set(
            &day_key,
            &DailySpend {
                day: receipt.day,
                spent: receipt.spent_today,
            },
        );
        bump_daily_spend(&env, &day_key);
        bump_persistent(&env, &DataKey::Policy(agent.clone()));

        stats.approved_count = stats.approved_count.checked_add(1).ok_or(Error::Overflow)?;
        stats.total_spent = stats
            .total_spent
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        token.transfer(&contract, &merchant, &amount);

        advance_audit_chain(
            &env,
            AUDIT_KIND_SPEND_APPROVED,
            DenyReason::None,
            amount,
            &zero_cap,
            &agent,
            &merchant,
        )?;
        SpendApproved {
            agent,
            merchant,
            amount,
            spent_today: receipt.spent_today,
            daily_remaining: receipt.daily_remaining,
        }
        .publish(&env);
        Ok(receipt)
    }

    /// Execute a v8 privacy- & co-signer-guarded spend.
    ///
    /// Combines two Soroban-native defenses in one atomic entrypoint:
    /// 1. **Merkle-Blind Private Allowlist:** If `MerchantMerkleRoot(agent)` is set,
    ///    verifies a salted O(log N) SHA-256 Merkle inclusion proof (`<= 20` levels =
    ///    up to 1,048,576 leaves under a 32-byte root). The recipient is public.
    /// 2. **Tier-2 Semantic Firewall Co-Signer:** If `Cosigner(agent)` is enabled and
    ///    `amount > fast_lane_limit`, verifies a single-use Ed25519 co-signature over
    ///    `SF_COSIGN_V1` (`compute_cosign_digest`) and consumes a persistent nullifier
    ///    before transferring tokens.
    #[allow(clippy::too_many_arguments)]
    pub fn spend_guarded(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        leaf_salt: Option<BytesN<32>>,
        merkle_proof: Vec<BytesN<32>>,
        intent_hash: BytesN<32>,
        cosign_expiry_ledger: u32,
        cosign_signature: Option<BytesN<64>>,
    ) -> Result<SpendReceipt, Error> {
        agent.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if intent_hash == BytesN::from_array(&env, &[0u8; 32]) {
            return Err(Error::InvalidCapability);
        }

        let paused = load_paused(&env);
        let token = token_client(&env);
        let contract = env.current_contract_address();
        let vault_balance = token.balance(&contract);
        let now = env.ledger().timestamp();
        let ledger = env.ledger().sequence();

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
        let quarantined = is_agent_quarantined(&env, &agent);

        let merkle_root: Option<BytesN<32>> = env
            .storage()
            .persistent()
            .get(&DataKey::MerchantMerkleRoot(agent.clone()));
        let merkle_override: Option<bool> = match &merkle_root {
            Some(root) => match &leaf_salt {
                Some(salt) => Some(verify_merkle_internal(
                    &env,
                    root,
                    &merchant,
                    salt,
                    &merkle_proof,
                )),
                None => Some(false),
            },
            None => None,
        };

        let mut receipt = evaluate_rules_core(
            paused,
            policy,
            spent_day,
            spent_today,
            vault_balance,
            now,
            &merchant,
            amount,
            quarantined,
            merkle_override,
        );

        let mut cosign_nullifier: Option<BytesN<32>> = None;
        if receipt.approved && is_immune_blocked(&env, &merchant) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::ImmuneBlocked);
        }
        if receipt.approved {
            if let Some(cosigner) = load_cosigner(&env, &agent) {
                if cosigner.enabled && amount > cosigner.fast_lane_limit {
                    match cosign_signature {
                        None => {
                            receipt = deny_preserving_bucket(
                                &env,
                                &agent,
                                now,
                                DenyReason::CosignerRequired,
                            );
                        }
                        Some(sig) => {
                            if cosign_expiry_ledger < ledger {
                                receipt = deny_preserving_bucket(
                                    &env,
                                    &agent,
                                    now,
                                    DenyReason::CosignerExpired,
                                );
                            } else {
                                let digest = compute_cosign_digest_internal(
                                    &env,
                                    &contract,
                                    &agent,
                                    &merchant,
                                    amount,
                                    &intent_hash,
                                    cosign_expiry_ledger,
                                );
                                if env
                                    .storage()
                                    .persistent()
                                    .has(&DataKey::CosignNullifier(digest.clone()))
                                {
                                    receipt = deny_preserving_bucket(
                                        &env,
                                        &agent,
                                        now,
                                        DenyReason::CosignerReplayed,
                                    );
                                } else {
                                    let digest_bytes = Bytes::from_slice(&env, &digest.to_array());
                                    env.crypto().ed25519_verify(
                                        &cosigner.pubkey,
                                        &digest_bytes,
                                        &sig,
                                    );
                                    cosign_nullifier = Some(digest);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut stats = read_stats(&env);
        if !receipt.approved {
            stats.denied_count = stats.denied_count.checked_add(1).ok_or(Error::Overflow)?;
            env.storage().instance().set(&DataKey::Stats, &stats);
            bump_instance(&env);
            let tripped = record_circuit_breaker_denial(&env, &agent, receipt.reason, now);
            advance_audit_chain(
                &env,
                if tripped {
                    AUDIT_KIND_AUTO_QUARANTINED
                } else {
                    AUDIT_KIND_SPEND_DENIED
                },
                receipt.reason,
                amount,
                &intent_hash,
                &agent,
                &merchant,
            )?;
            SpendDenied {
                agent,
                merchant,
                amount,
                reason: receipt.reason,
            }
            .publish(&env);
            return Ok(receipt);
        }

        // Consume single-use co-sign nullifier FIRST before moving tokens.
        if let Some(digest) = cosign_nullifier {
            let nullifier_key = DataKey::CosignNullifier(digest);
            env.storage().persistent().set(
                &nullifier_key,
                &ConsumedNullifier {
                    consumed_ledger: ledger,
                    consumed_at: now,
                },
            );
            bump_persistent(&env, &nullifier_key);
        }

        let merkle_key = DataKey::MerchantMerkleRoot(agent.clone());
        if env.storage().persistent().has(&merkle_key) {
            bump_persistent(&env, &merkle_key);
        }
        let cosigner_key = DataKey::Cosigner(agent.clone());
        if env.storage().persistent().has(&cosigner_key) {
            bump_persistent(&env, &cosigner_key);
        }

        reset_circuit_breaker_streak(&env, &agent);
        let day_key = DataKey::DailySpend(agent.clone());
        env.storage().persistent().set(
            &day_key,
            &DailySpend {
                day: receipt.day,
                spent: receipt.spent_today,
            },
        );
        bump_daily_spend(&env, &day_key);
        bump_persistent(&env, &DataKey::Policy(agent.clone()));

        stats.approved_count = stats.approved_count.checked_add(1).ok_or(Error::Overflow)?;
        stats.total_spent = stats
            .total_spent
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        token.transfer(&contract, &merchant, &amount);

        advance_audit_chain(
            &env,
            AUDIT_KIND_SPEND_APPROVED,
            DenyReason::None,
            amount,
            &intent_hash,
            &agent,
            &merchant,
        )?;
        SpendApproved {
            agent,
            merchant,
            amount,
            spent_today: receipt.spent_today,
            daily_remaining: receipt.daily_remaining,
        }
        .publish(&env);
        Ok(receipt)
    }

    /// Redeem a single-use intent-bound capability for one payment.
    ///
    /// `agent` must authorize this exact call. The capability bindings (agent,
    /// merchant, token, expiry ledger, nullifier, exact `intent_hash`, max
    /// amount) and the base vault policy are evaluated atomically; the
    /// capability's `cap_id` is consumed in the nullifier before the token
    /// transfer. A denied attempt is still a successful invocation that counts
    /// the denial and publishes [`SpendDenied`] + [`CapabilityDenied`], so the
    /// deny trail is never erased by a silent revert.
    #[allow(clippy::too_many_arguments)]
    pub fn spend_with_capability(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        cap_id: BytesN<32>,
        intent_hash: BytesN<32>,
    ) -> Result<SpendReceipt, Error> {
        agent.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }

        let paused = load_paused(&env);
        let token = token_client(&env);
        let contract = env.current_contract_address();
        let vault_balance = token.balance(&contract);
        let now = env.ledger().timestamp();
        let ledger = env.ledger().sequence();
        let (mut receipt, expiry_ledger) = evaluate_capability(
            &env,
            paused,
            vault_balance,
            now,
            ledger,
            &agent,
            &merchant,
            amount,
            &cap_id,
            &intent_hash,
        );
        if receipt.approved && is_immune_blocked(&env, &merchant) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::ImmuneBlocked);
        }

        let mut stats = read_stats(&env);
        if !receipt.approved {
            stats.denied_count = stats.denied_count.checked_add(1).ok_or(Error::Overflow)?;
            env.storage().instance().set(&DataKey::Stats, &stats);
            bump_instance(&env);
            let audit_kind = if receipt.reason == DenyReason::CanaryTriggered {
                trigger_canary_quarantine(
                    &env,
                    &cap_id,
                    &agent,
                    &merchant,
                    amount,
                    &intent_hash,
                    now,
                    ledger,
                );
                AUDIT_KIND_CANARY_TRIGGERED
            } else {
                let tripped = record_circuit_breaker_denial(&env, &agent, receipt.reason, now);
                if tripped {
                    AUDIT_KIND_AUTO_QUARANTINED
                } else {
                    AUDIT_KIND_SPEND_DENIED
                }
            };
            advance_audit_chain(
                &env,
                audit_kind,
                receipt.reason,
                amount,
                &cap_id,
                &agent,
                &merchant,
            )?;
            SpendDenied {
                agent: agent.clone(),
                merchant: merchant.clone(),
                amount,
                reason: receipt.reason,
            }
            .publish(&env);
            CapabilityDenied {
                agent,
                cap_id,
                merchant,
                amount,
                reason: receipt.reason,
                intent_hash,
            }
            .publish(&env);
            return Ok(receipt);
        }

        // Single-use nullifier FIRST, then the daily bucket and counters, then the
        // external token transfer: a failed transfer reverts the whole invocation.
        reset_circuit_breaker_streak(&env, &agent);
        let nullifier_key = DataKey::Nullifier(cap_id.clone());
        env.storage().persistent().set(
            &nullifier_key,
            &ConsumedNullifier {
                consumed_ledger: ledger,
                consumed_at: now,
            },
        );
        bump_grant(&env, &nullifier_key, expiry_ledger);
        bump_grant(&env, &DataKey::Capability(cap_id.clone()), expiry_ledger);

        let day_key = DataKey::DailySpend(agent.clone());
        env.storage().persistent().set(
            &day_key,
            &DailySpend {
                day: receipt.day,
                spent: receipt.spent_today,
            },
        );
        bump_daily_spend(&env, &day_key);
        bump_persistent(&env, &DataKey::Policy(agent.clone()));

        stats.approved_count = stats.approved_count.checked_add(1).ok_or(Error::Overflow)?;
        stats.total_spent = stats
            .total_spent
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        token.transfer(&contract, &merchant, &amount);

        advance_audit_chain(
            &env,
            AUDIT_KIND_SPEND_APPROVED,
            DenyReason::None,
            amount,
            &cap_id,
            &agent,
            &merchant,
        )?;
        SpendApproved {
            agent: agent.clone(),
            merchant: merchant.clone(),
            amount,
            spent_today: receipt.spent_today,
            daily_remaining: receipt.daily_remaining,
        }
        .publish(&env);
        CapabilitySpent {
            agent,
            cap_id,
            merchant,
            amount,
            intent_hash,
            consumed_ledger: ledger,
            spent_today: receipt.spent_today,
            daily_remaining: receipt.daily_remaining,
        }
        .publish(&env);
        Ok(receipt)
    }

    // ---------------------------------------------------------------------
    // Read-only views (no auth, no state changes)
    // ---------------------------------------------------------------------

    /// Simulate a spend with the exact same rules as [`Self::spend`], without auth,
    /// events or state changes. Agents use this as a preflight guard: if
    /// `approved == false` there is no point signing the transaction.
    pub fn preview_spend(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
    ) -> Result<SpendReceipt, Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let paused = load_paused(&env);
        let token = token_client(&env);
        let vault_balance = token.balance(&env.current_contract_address());
        let now = env.ledger().timestamp();
        let mut receipt = evaluate(&env, paused, vault_balance, now, &agent, &merchant, amount);
        if receipt.approved && is_immune_blocked(&env, &merchant) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::ImmuneBlocked);
        } else if (receipt.approved || receipt.reason == DenyReason::MerchantNotAllowed)
            && env
                .storage()
                .persistent()
                .has(&DataKey::MerchantMerkleRoot(agent.clone()))
        {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::MerkleProofInvalid);
        } else if receipt.approved && requires_cosigner(&env, &agent, amount) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::CosignerRequired);
        }
        Ok(receipt)
    }

    /// Simulate [`Self::spend_with_capability`] with the exact same rules,
    /// without auth, events, nullifier consumption or state changes.
    pub fn preview_spend_with_capability(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        cap_id: BytesN<32>,
        intent_hash: BytesN<32>,
    ) -> Result<SpendReceipt, Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let paused = load_paused(&env);
        let token = token_client(&env);
        let vault_balance = token.balance(&env.current_contract_address());
        let now = env.ledger().timestamp();
        let ledger = env.ledger().sequence();
        let (mut receipt, _) = evaluate_capability(
            &env,
            paused,
            vault_balance,
            now,
            ledger,
            &agent,
            &merchant,
            amount,
            &cap_id,
            &intent_hash,
        );
        if receipt.approved && is_immune_blocked(&env, &merchant) {
            receipt = deny_preserving_bucket(&env, &agent, now, DenyReason::ImmuneBlocked);
        }
        Ok(receipt)
    }

    /// Evaluate a spend against an explicit policy and state snapshot, without
    /// touching storage, auth, events or tokens.
    ///
    /// This is the pure decision function of the contract exposed for what-if
    /// policy design, off-chain preflight checks and cross-implementation parity
    /// tests. Passing `policy = None` models an unregistered agent.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_hypothetical(
        env: Env,
        paused: bool,
        policy: Option<Policy>,
        spent_day: u64,
        spent_today: i128,
        vault_balance: i128,
        now: u64,
        merchant: Address,
        amount: i128,
    ) -> Result<SpendReceipt, Error> {
        let _ = env;
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        Ok(evaluate_rules(
            paused,
            policy,
            spent_day,
            spent_today,
            vault_balance,
            now,
            &merchant,
            amount,
        ))
    }
}
