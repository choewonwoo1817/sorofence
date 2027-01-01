#![cfg(test)]
extern crate std;

use super::*;
use soroban_sdk::{
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, Events as _, Ledger as _, MockAuth, MockAuthInvoke,
    },
    token::{StellarAssetClient, TokenClient},
    vec, Env, Event as _, IntoVal,
};

const XLM: i128 = 10_000_000; // 1 XLM in stroops (7 decimals)
const T0: u64 = 1_797_163_200; // 2026-12-13 12:00:00 UTC, day 20800

struct Harness {
    env: Env,
    contract_id: Address,
    owner: Address,
    token: Address,
}

impl Harness {
    fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(T0);
        let owner = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(owner.clone());
        let token = sac.address();
        let contract_id = env.register(OrbitGuardPolicy, (owner.clone(), token.clone()));
        Harness {
            env,
            contract_id,
            owner,
            token,
        }
    }

    fn client(&self) -> OrbitGuardPolicyClient<'_> {
        OrbitGuardPolicyClient::new(&self.env, &self.contract_id)
    }

    fn mint(&self, to: &Address, amount: i128) {
        StellarAssetClient::new(&self.env, &self.token).mint(to, &amount);
    }

    fn balance(&self, of: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(of)
    }

    fn simple_policy(&self, per_tx: i128, daily: i128, merchants: Vec<Address>) -> Policy {
        Policy {
            active: true,
            per_tx_limit: per_tx,
            daily_limit: daily,
            allowed_merchants: merchants,
            expires_at: 0,
        }
    }

    /// Deposit `amount` (minting fresh tokens to the owner first) and register `agent`.
    fn funded_vault_with_agent(&self, agent: &Address, merchant: &Address, amount: i128) -> Policy {
        self.mint(&self.owner, amount);
        self.client().deposit(&amount);
        let policy = self.simple_policy(5 * XLM, 10 * XLM, vec![&self.env, merchant.clone()]);
        self.client().register_agent(agent, &policy);
        policy
    }
}

// ---------------------------------------------------------------------------
// Constructor & owner operations
// ---------------------------------------------------------------------------

#[test]
fn constructor_sets_expected_defaults() {
    let h = Harness::new();
    let client = h.client();
    let config = client.get_config();
    assert_eq!(config.owner, h.owner);
    assert_eq!(config.token, h.token);
    assert!(!config.paused);

    let stats = client.get_stats();
    assert_eq!(stats.approved_count, 0);
    assert_eq!(stats.denied_count, 0);
    assert_eq!(stats.total_spent, 0);
    assert_eq!(stats.total_deposited, 0);
    assert_eq!(stats.total_withdrawn, 0);
    assert_eq!(client.get_agents().len(), 0);
    assert_eq!(client.vault_balance(), 0);
}

#[test]
fn deposit_and_withdraw_accounting() {
    let h = Harness::new();
    let client = h.client();
    let recipient = Address::generate(&h.env);

    h.mint(&h.owner, 100 * XLM);
    let vault_after_deposit = client.deposit(&(50 * XLM));
    assert_eq!(vault_after_deposit, 50 * XLM);
    assert_eq!(h.balance(&h.contract_id), 50 * XLM);
    assert_eq!(h.balance(&h.owner), 50 * XLM);
    assert_eq!(client.vault_balance(), 50 * XLM);

    let vault_after_withdraw = client.withdraw(&recipient, &(20 * XLM));
    assert_eq!(vault_after_withdraw, 30 * XLM);
    assert_eq!(h.balance(&recipient), 20 * XLM);
    assert_eq!(h.balance(&h.contract_id), 30 * XLM);

    let stats = client.get_stats();
    assert_eq!(stats.total_deposited, 50 * XLM);
    assert_eq!(stats.total_withdrawn, 20 * XLM);
}

#[test]
fn deposit_rejects_non_positive_and_withdraw_rejects_overdraw() {
    let h = Harness::new();
    let client = h.client();
    let to = Address::generate(&h.env);

    assert_eq!(client.try_deposit(&0), Err(Ok(Error::InvalidAmount)));
    assert_eq!(client.try_deposit(&-1), Err(Ok(Error::InvalidAmount)));
    assert_eq!(
        client.try_withdraw(&to, &0),
        Err(Ok(Error::InvalidAmount))
    );

    h.mint(&h.owner, 10 * XLM);
    client.deposit(&(10 * XLM));
    assert_eq!(
        client.try_withdraw(&to, &(11 * XLM)),
        Err(Ok(Error::InsufficientVaultBalance))
    );
    // Failed calls change nothing.
    assert_eq!(client.vault_balance(), 10 * XLM);
    assert_eq!(client.get_stats().total_withdrawn, 0);
}

#[test]
fn register_agent_validates_policy() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);

    // per_tx_limit must be positive
    let mut p = h.simple_policy(0, 10 * XLM, vec![&h.env, merchant.clone()]);
    assert_eq!(
        client.try_register_agent(&agent, &p),
        Err(Ok(Error::InvalidPolicy))
    );
    p.per_tx_limit = -1;
    assert_eq!(
        client.try_register_agent(&agent, &p),
        Err(Ok(Error::InvalidPolicy))
    );

    // daily_limit must be >= per_tx_limit
    let p = h.simple_policy(10 * XLM, 5 * XLM, vec![&h.env, merchant.clone()]);
    assert_eq!(
        client.try_register_agent(&agent, &p),
        Err(Ok(Error::InvalidPolicy))
    );

    // expiry in the past (or exactly now) is rejected
    let mut p = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    p.expires_at = T0;
    assert_eq!(
        client.try_register_agent(&agent, &p),
        Err(Ok(Error::InvalidPolicy))
    );

    // More merchants than MAX_MERCHANTS
    let mut merchants = Vec::new(&h.env);
    for _ in 0..=MAX_MERCHANTS {
        merchants.push_back(Address::generate(&h.env));
    }
    let p = h.simple_policy(5 * XLM, 10 * XLM, merchants);
    assert_eq!(
        client.try_register_agent(&agent, &p),
        Err(Ok(Error::TooManyMerchants))
    );

    assert_eq!(client.get_agents().len(), 0);
}

#[test]
fn register_agent_rejects_duplicates_and_enforces_max_agents() {
    let h = Harness::new();
    let client = h.client();
    let merchant = Address::generate(&h.env);
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant]);

    let first = Address::generate(&h.env);
    client.register_agent(&first, &policy);
    assert_eq!(
        client.try_register_agent(&first, &policy),
        Err(Ok(Error::AgentAlreadyRegistered))
    );

    for _ in 1..MAX_AGENTS {
        let a = Address::generate(&h.env);
        client.register_agent(&a, &policy);
    }
    assert_eq!(client.get_agents().len(), MAX_AGENTS);

    let extra = Address::generate(&h.env);
    assert_eq!(
        client.try_register_agent(&extra, &policy),
        Err(Ok(Error::TooManyAgents))
    );
    assert_eq!(client.get_agents().len(), MAX_AGENTS);
    assert!(client.get_policy(&extra).is_none());
}

#[test]
fn update_policy_changes_limits_and_can_reactivate() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    // Tighten the per-tx limit.
    let mut updated = h.simple_policy(1 * XLM, 2 * XLM, vec![&h.env, merchant.clone()]);
    client.update_policy(&agent, &updated);
    let stored = client.get_policy(&agent).unwrap();
    assert_eq!(stored.per_tx_limit, 1 * XLM);
    assert_eq!(stored.daily_limit, 2 * XLM);

    // Over the new per-tx limit -> denied but recorded.
    let receipt = client.spend(&agent, &merchant, &(2 * XLM));
    assert!(!receipt.approved);
    assert_eq!(receipt.reason, DenyReason::AmountExceedsPerTx);

    // Revoke -> denied -> re-activate through update_policy.
    client.revoke_agent(&agent);
    let receipt = client.spend(&agent, &merchant, &XLM);
    assert_eq!(receipt.reason, DenyReason::AgentRevoked);

    updated.active = true;
    client.update_policy(&agent, &updated);
    let receipt = client.spend(&agent, &merchant, &XLM);
    assert!(receipt.approved);
    assert_eq!(receipt.reason, DenyReason::None);

    // Invalid update is rejected and leaves the stored policy untouched.
    let mut broken = updated.clone();
    broken.per_tx_limit = 0;
    assert_eq!(
        client.try_update_policy(&agent, &broken),
        Err(Ok(Error::InvalidPolicy))
    );
    assert_eq!(client.get_policy(&agent).unwrap().per_tx_limit, XLM);
}

#[test]
fn update_or_revoke_unknown_agent_fails() {
    let h = Harness::new();
    let client = h.client();
    let stranger = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let p = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant]);

    assert_eq!(
        client.try_update_policy(&stranger, &p),
        Err(Ok(Error::AgentNotFound))
    );
    assert_eq!(
        client.try_revoke_agent(&stranger),
        Err(Ok(Error::AgentNotFound))
    );
}

#[test]
fn set_paused_blocks_spending_but_not_withdrawals() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let to = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    client.set_paused(&true);
    assert!(client.get_config().paused);
    let receipt = client.spend(&agent, &merchant, &XLM);
    assert!(!receipt.approved);
    assert_eq!(receipt.reason, DenyReason::VaultPaused);
    assert_eq!(h.balance(&merchant), 0);

    // The owner can still withdraw while paused.
    let remaining = client.withdraw(&to, &(50 * XLM));
    assert_eq!(remaining, 0);
    assert_eq!(h.balance(&to), 50 * XLM);

    client.set_paused(&false);
    assert!(!client.get_config().paused);
}

// ---------------------------------------------------------------------------
// Spend: approved path
// ---------------------------------------------------------------------------

#[test]
fn spend_approved_moves_tokens_and_tracks_state() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    let receipt = client.spend(&agent, &merchant, &(3 * XLM));
    assert!(receipt.approved);
    assert_eq!(receipt.reason, DenyReason::None);
    assert_eq!(receipt.spent_today, 3 * XLM);
    assert_eq!(receipt.daily_remaining, 7 * XLM);
    assert_eq!(receipt.day, 20800);

    assert_eq!(h.balance(&merchant), 3 * XLM);
    assert_eq!(client.vault_balance(), 47 * XLM);

    let stats = client.get_stats();
    assert_eq!(stats.approved_count, 1);
    assert_eq!(stats.denied_count, 0);
    assert_eq!(stats.total_spent, 3 * XLM);

    let daily = client.get_daily_spend(&agent);
    assert_eq!(daily.day, 20800);
    assert_eq!(daily.spent, 3 * XLM);

    // A second spend in the same day accumulates.
    let receipt = client.spend(&agent, &merchant, &(2 * XLM));
    assert!(receipt.approved);
    assert_eq!(receipt.spent_today, 5 * XLM);
    assert_eq!(receipt.daily_remaining, 5 * XLM);
    assert_eq!(h.balance(&merchant), 5 * XLM);
}

#[test]
fn spend_denied_when_over_daily_limit_and_budget_rolls_over_next_day() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    assert!(client.spend(&agent, &merchant, &(5 * XLM)).approved);
    assert!(client.spend(&agent, &merchant, &(5 * XLM)).approved);
    assert_eq!(client.spend(&agent, &merchant, &(6 * XLM)).reason, DenyReason::AmountExceedsPerTx);

    let denied = client.spend(&agent, &merchant, &(1 * XLM));
    assert!(!denied.approved);
    assert_eq!(denied.reason, DenyReason::AmountExceedsDailyLimit);
    assert_eq!(denied.spent_today, 10 * XLM);
    assert_eq!(denied.daily_remaining, 0);
    assert_eq!(h.balance(&merchant), 10 * XLM);

    // Advance to the next UTC day: the bucket resets.
    h.env.ledger().set_timestamp(T0 + DAY_SECONDS);
    let fresh = client.get_daily_spend(&agent);
    assert_eq!(fresh.day, 20801);
    assert_eq!(fresh.spent, 0);

    let ok = client.spend(&agent, &merchant, &(5 * XLM));
    assert!(ok.approved);
    assert_eq!(ok.spent_today, 5 * XLM);
    assert_eq!(ok.daily_remaining, 5 * XLM);
    assert_eq!(client.get_daily_spend(&agent).spent, 5 * XLM);
}

#[test]
fn policy_changes_keep_realized_spend_until_utc_midnight() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let mut policy = h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    let midnight = (T0 / DAY_SECONDS + 1) * DAY_SECONDS;
    h.env.ledger().set_timestamp(midnight - 1);
    assert!(client.spend(&agent, &merchant, &(5 * XLM)).approved);

    // Re-activation under a lower limit preserves spending already settled.
    client.revoke_agent(&agent);
    policy.per_tx_limit = 2 * XLM;
    policy.daily_limit = 4 * XLM;
    client.update_policy(&agent, &policy);
    let denied = client.preview_spend(&agent, &merchant, &XLM);
    assert_eq!(denied.reason, DenyReason::AmountExceedsDailyLimit);
    assert!(!denied.approved);
    assert_eq!((denied.spent_today, denied.daily_remaining), (5 * XLM, 0));
    assert_eq!(client.spend(&agent, &merchant, &XLM), denied);
    assert_eq!(h.balance(&merchant), 5 * XLM);

    // Raising the limit releases only the difference.
    policy.daily_limit = 6 * XLM;
    client.update_policy(&agent, &policy);
    let exact = client.preview_spend(&agent, &merchant, &XLM);
    assert!(exact.approved);
    assert_eq!((exact.spent_today, exact.daily_remaining), (6 * XLM, 0));
    assert_eq!(client.get_daily_spend(&agent).spent, 5 * XLM);
    assert_eq!(client.spend(&agent, &merchant, &XLM), exact);

    h.env.ledger().set_timestamp(midnight);
    assert_eq!(client.get_daily_spend(&agent).spent, 0);
    let fresh = client.preview_spend(&agent, &merchant, &XLM);
    assert!(fresh.approved);
    assert_eq!(fresh.day, exact.day + 1);
    assert_eq!((fresh.spent_today, fresh.daily_remaining), (XLM, 5 * XLM));
    assert_eq!(client.spend(&agent, &merchant, &XLM), fresh);
    assert_eq!(h.balance(&merchant), 7 * XLM);
    assert_eq!(client.vault_balance(), 43 * XLM);
}

#[test]
fn spend_denied_when_expired() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    let mut policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    policy.expires_at = T0 + 60;
    client.update_policy(&agent, &policy);

    // At exactly expires_at the policy is still valid.
    h.env.ledger().set_timestamp(T0 + 60);
    assert!(client.spend(&agent, &merchant, &XLM).approved);

    h.env.ledger().set_timestamp(T0 + 61);
    let receipt = client.spend(&agent, &merchant, &XLM);
    assert!(!receipt.approved);
    assert_eq!(receipt.reason, DenyReason::PolicyExpired);
    assert_eq!(h.balance(&merchant), XLM);
}

#[test]
fn spend_denied_for_unknown_merchant_and_unknown_agent() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let stranger_merchant = Address::generate(&h.env);
    let stranger_agent = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    let receipt = client.spend(&agent, &stranger_merchant, &XLM);
    assert!(!receipt.approved);
    assert_eq!(receipt.reason, DenyReason::MerchantNotAllowed);
    assert_eq!(h.balance(&stranger_merchant), 0);

    let receipt = client.spend(&stranger_agent, &merchant, &XLM);
    assert!(!receipt.approved);
    assert_eq!(receipt.reason, DenyReason::AgentNotRegistered);

    let stats = client.get_stats();
    assert_eq!(stats.approved_count, 0);
    assert_eq!(stats.denied_count, 2);
    assert_eq!(stats.total_spent, 0);
    assert_eq!(client.vault_balance(), 50 * XLM);
}

#[test]
fn spend_denied_when_vault_insufficient() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.mint(&h.owner, 2 * XLM);
    client.deposit(&(2 * XLM));
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    client.register_agent(&agent, &policy);

    let receipt = client.spend(&agent, &merchant, &(3 * XLM));
    assert!(!receipt.approved);
    assert_eq!(receipt.reason, DenyReason::VaultInsufficient);
    assert_eq!(receipt.spent_today, 0);
    assert_eq!(h.balance(&merchant), 0);
    assert_eq!(client.get_stats().denied_count, 1);
}

#[test]
fn spend_rejects_non_positive_amounts_without_state_change() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    assert_eq!(
        client.try_spend(&agent, &merchant, &0),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_spend(&agent, &merchant, &-XLM),
        Err(Ok(Error::InvalidAmount))
    );

    let stats = client.get_stats();
    assert_eq!(stats.approved_count, 0);
    assert_eq!(stats.denied_count, 0);
    assert_eq!(client.get_daily_spend(&agent).spent, 0);
    assert_eq!(client.vault_balance(), 50 * XLM);
}

#[test]
fn preview_spend_matches_spend_and_is_pure() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let unknown = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    // Preview of a valid spend approves and projects the new totals, but changes nothing.
    let preview = client.preview_spend(&agent, &merchant, &(4 * XLM));
    assert!(preview.approved);
    assert_eq!(preview.spent_today, 4 * XLM);
    assert_eq!(preview.daily_remaining, 6 * XLM);
    assert_eq!(client.get_daily_spend(&agent).spent, 0);
    assert_eq!(client.get_stats().approved_count, 0);
    assert_eq!(client.vault_balance(), 50 * XLM);
    assert_eq!(h.balance(&merchant), 0);
    assert_eq!(h.env.events().all().events().len(), 0);

    // The real spend returns the same receipt the preview predicted.
    let actual = client.spend(&agent, &merchant, &(4 * XLM));
    assert_eq!(actual, preview);

    // Preview now accounts for the spend already made today.
    let preview = client.preview_spend(&agent, &merchant, &(4 * XLM));
    assert!(preview.approved);
    assert_eq!(preview.spent_today, 8 * XLM);
    assert_eq!(preview.daily_remaining, 2 * XLM);

    // Preview denial matches the reason the real call would give.
    let preview = client.preview_spend(&agent, &unknown, &XLM);
    assert!(!preview.approved);
    assert_eq!(preview.reason, DenyReason::MerchantNotAllowed);
    assert_eq!(
        client.try_preview_spend(&agent, &merchant, &0),
        Err(Ok(Error::InvalidAmount))
    );
}

// ---------------------------------------------------------------------------
// Authorization & events
// ---------------------------------------------------------------------------

#[test]
fn owner_operations_require_owner_auth() {
    let env = Env::default();
    env.ledger().set_timestamp(T0);
    let owner = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token = sac.address();
    let contract_id = env.register(OrbitGuardPolicy, (owner.clone(), token.clone()));
    let client = OrbitGuardPolicyClient::new(&env, &contract_id);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let policy = Policy {
        active: true,
        per_tx_limit: 5 * XLM,
        daily_limit: 10 * XLM,
        allowed_merchants: vec![&env, merchant.clone()],
        expires_at: 0,
    };

    // No auth mocked: every owner-only entry point must fail.
    assert!(client.try_register_agent(&agent, &policy).is_err());
    assert!(client.try_set_paused(&true).is_err());
    assert!(client.try_revoke_agent(&agent).is_err());
    assert!(client.try_update_policy(&agent, &policy).is_err());
    assert!(client.try_deposit(&XLM).is_err());
    assert!(client.try_withdraw(&owner, &XLM).is_err());

    // Authorize exactly register_agent(agent, policy) by the stored owner.
    env.mock_auths(&[MockAuth {
        address: &owner,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "register_agent",
            args: (&agent, &policy).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.register_agent(&agent, &policy);
    let auths = env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, owner);
}

#[test]
fn spend_requires_agent_auth_on_exact_arguments() {
    let env = Env::default();
    env.ledger().set_timestamp(T0);
    let owner = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token = sac.address();
    let contract_id = env.register(OrbitGuardPolicy, (owner.clone(), token.clone()));
    let client = OrbitGuardPolicyClient::new(&env, &contract_id);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let amount = 2 * XLM;
    let policy = Policy {
        active: true,
        per_tx_limit: 5 * XLM,
        daily_limit: 10 * XLM,
        allowed_merchants: vec![&env, merchant.clone()],
        expires_at: 0,
    };

    // Set up state with blanket auths, then clear them by re-creating the auth context.
    env.mock_all_auths();
    client.register_agent(&agent, &policy);
    StellarAssetClient::new(&env, &token).mint(&owner, &(10 * XLM));
    client.deposit(&(10 * XLM));

    // Authorize only this exact agent -> spend(agent, merchant, amount) call.
    env.mock_auths(&[MockAuth {
        address: &agent,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "spend",
            args: (&agent, &merchant, &amount).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    let receipt = client.spend(&agent, &merchant, &amount);
    assert!(receipt.approved);
    let auths = env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, agent);
}

#[test]
fn auth_is_enforced_for_spend_and_preview_needs_none() {
    // Start with an unregistered agent in an environment without mocked authorizations.
    let env = Env::default();
    env.ledger().set_timestamp(T0);
    let owner = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token = sac.address();
    let contract = env.register(OrbitGuardPolicy, (owner.clone(), token));
    let client = OrbitGuardPolicyClient::new(&env, &contract);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    // Preview needs no auth even before anyone registers the agent.
    let preview = client.preview_spend(&agent, &merchant, &XLM);
    assert!(!preview.approved);
    assert_eq!(preview.reason, DenyReason::AgentNotRegistered);

    // Without an agent auth entry the host refuses the call.
    assert!(client.try_spend(&agent, &merchant, &XLM).is_err());
}

#[test]
fn events_are_published_for_spend_outcomes() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    let receipt = client.spend(&agent, &merchant, &(3 * XLM));
    assert!(receipt.approved);
    let expected = SpendApproved {
        agent: agent.clone(),
        merchant: merchant.clone(),
        amount: 3 * XLM,
        spent_today: 3 * XLM,
        daily_remaining: 7 * XLM,
    }
    .to_xdr(&h.env, &h.contract_id);
    let events = h.env.events().all();
    assert!(events.events().contains(&expected));
    let topics: Vec<soroban_sdk::Val> = (
        soroban_sdk::symbol_short!("transfer"),
        h.contract_id.clone(),
        merchant.clone(),
        TokenClient::new(&h.env, &h.token).name(),
    ).into_val(&h.env);
    assert_eq!(
        events.filter_by_contract(&h.token),
        vec![&h.env, (h.token.clone(), topics, (3 * XLM).into_val(&h.env))]
    );

    let receipt = client.spend(&agent, &merchant, &(9 * XLM));
    assert!(!receipt.approved);
    let expected = SpendDenied {
        agent: agent.clone(),
        merchant: merchant.clone(),
        amount: 9 * XLM,
        reason: DenyReason::AmountExceedsPerTx,
    }
    .to_xdr(&h.env, &h.contract_id);
    let events = h.env.events().all();
    assert!(events.events().contains(&expected));
    // A denied spend moves no tokens, so only SpendDenied + AuditChainAdvanced are emitted.
    assert_eq!(events.events().len(), 2);
}

#[test]
fn registration_and_revocation_events_are_published() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant]);
    client.register_agent(&agent, &policy);
    let expected = AgentRegistered {
        agent: agent.clone(),
        per_tx_limit: 5 * XLM,
        daily_limit: 10 * XLM,
        expires_at: 0,
    }
    .to_xdr(&h.env, &h.contract_id);
    assert_eq!(h.env.events().all().events(), &[expected]);

    client.revoke_agent(&agent);
    let expected = AgentRevoked { agent }.to_xdr(&h.env, &h.contract_id);
    assert_eq!(h.env.events().all().events(), &[expected]);
}

#[test]
fn storage_ttls_are_extended() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    client.spend(&agent, &merchant, &XLM);

    let (instance_ttl, policy_ttl, spend_ttl) = h.env.as_contract(&h.contract_id, || {
        (
            h.env.storage().instance().get_ttl(),
            h.env.storage().persistent().get_ttl(&DataKey::Policy(agent.clone())),
            h.env.storage().persistent().get_ttl(&DataKey::DailySpend(agent.clone())),
        )
    });
    assert!(instance_ttl >= BUMP_THRESHOLD);
    assert_eq!(instance_ttl, BUMP_TO);
    assert_eq!(policy_ttl, BUMP_TO);
    assert_eq!(spend_ttl, 2 * DAY_IN_LEDGERS);
}

// ---------------------------------------------------------------------------
// Pure hypothetical evaluation
// ---------------------------------------------------------------------------

#[test]
fn evaluate_hypothetical_is_pure_and_matches_spend() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    h.mint(&h.owner, 50 * XLM);
    client.deposit(&(50 * XLM));
    client.register_agent(&agent, &policy);

    // Hypothetical evaluation of a valid spend equals the real preview.
    let hypothetical = client
        .evaluate_hypothetical(
            &false,
            &Some(policy.clone()),
            &20800u64,
            &0i128,
            &(50 * XLM),
            &T0,
            &merchant,
            &(3 * XLM),
        );
    let preview = client.preview_spend(&agent, &merchant, &(3 * XLM));
    assert_eq!(hypothetical, preview);
    assert!(hypothetical.approved);

    // Nothing was stored or moved by the hypothetical call.
    assert_eq!(client.get_stats().approved_count, 0);
    assert_eq!(client.get_daily_spend(&agent).spent, 0);
    assert_eq!(h.balance(&merchant), 0);

    // A stale day bucket is ignored, exactly like the stateful path.
    let rolled = client
        .evaluate_hypothetical(
            &false,
            &Some(policy.clone()),
            &20799u64,
            &(10 * XLM),
            &(50 * XLM),
            &T0,
            &merchant,
            &(5 * XLM),
        );
    assert!(rolled.approved);
    assert_eq!(rolled.spent_today, 5 * XLM);
    assert_eq!(rolled.daily_remaining, 5 * XLM);

    // `None` policy models an unregistered agent.
    let unregistered = client.evaluate_hypothetical(
        &false,
        &None::<Policy>,
        &0u64,
        &0i128,
        &0i128,
        &T0,
        &merchant,
        &XLM,
    );
    assert!(!unregistered.approved);
    assert_eq!(unregistered.reason, DenyReason::AgentNotRegistered);

    // Non-positive amounts are argument errors, not receipts.
    assert_eq!(
        client.try_evaluate_hypothetical(
            &false,
            &Some(policy),
            &20800u64,
            &0i128,
            &(50 * XLM),
            &T0,
            &merchant,
            &0i128,
        ),
        Err(Ok(Error::InvalidAmount))
    );
}

// ---------------------------------------------------------------------------
// Cross-implementation parity vectors
// ---------------------------------------------------------------------------

/// Every vector in `shared/parity_vectors.json` is executed through the real
/// contract (`spend`) and compared with the expected outcome. The Python
/// preflight engine runs the very same file (console/tests/test_preflight.py),
/// so the off-chain guard and the on-chain guard can never silently drift apart.
#[test]
fn parity_vectors_match_contract() {
    let raw = include_str!("../../../shared/parity_vectors.json");
    let doc: serde_json::Value = serde_json::from_str(raw).expect("valid parity vectors json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    check_vector_inventory(&doc, vectors, 26);
    assert_eq!(doc["decimals"], 7);
    assert_eq!(parse_i128(&doc["i128_max"]), i128::MAX);

    for vector in vectors {
        run_parity_vector(vector);
    }
}

fn check_vector_inventory(doc: &serde_json::Value, vectors: &[serde_json::Value], expected: usize) {
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["day_seconds"], 86_400);
    assert_eq!(vectors.len(), expected, "unexpected number of shared cases");
    let mut ids = std::collections::BTreeSet::new();
    for vector in vectors {
        let id = vector["id"].as_str().expect("vector id");
        assert!(!id.trim().is_empty() && ids.insert(id), "empty or duplicate case id: {id}");
    }
}

fn parse_i128(v: &serde_json::Value) -> i128 {
    v.as_str()
        .expect("amounts are strings")
        .parse::<i128>()
        .expect("valid i128")
}

fn run_parity_vector(vector: &serde_json::Value) {
    let id = vector["id"].as_str().expect("vector id");
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant_a = Address::generate(&env);
    let merchant_b = Address::generate(&env);
    let unknown = Address::generate(&env);

    let addr_for = |label: &str| -> Address {
        match label {
            "owner" => owner.clone(),
            "agent" => agent.clone(),
            "merchant_a" => merchant_a.clone(),
            "merchant_b" => merchant_b.clone(),
            _ => unknown.clone(),
        }
    };

    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token = sac.address();
    let registered = vector["registered"].as_bool().unwrap();
    let now = vector["now"].as_u64().unwrap();
    let vault_balance = parse_i128(&vector["vault_balance"]);
    let spent_today = parse_i128(&vector["spent_today"]);
    let spent_day = vector["spent_day"].as_u64().unwrap();

    // Register the contract and (when present) the policy. An already-expired
    // policy cannot pass registration validation, so register it one second
    // before its expiry and then move the ledger clock to `now`.
    let policy_json = &vector["policy"];
    let policy = if registered {
        let allowed_json = policy_json["allowed_merchants"].as_array().unwrap();
        let mut allowed = Vec::new(&env);
        for m in allowed_json {
            allowed.push_back(addr_for(m.as_str().unwrap()));
        }
        Policy {
            active: policy_json["active"].as_bool().unwrap(),
            per_tx_limit: parse_i128(&policy_json["per_tx_limit"]),
            daily_limit: parse_i128(&policy_json["daily_limit"]),
            allowed_merchants: allowed,
            expires_at: policy_json["expires_at"].as_u64().unwrap(),
        }
    } else {
        Policy {
            active: false,
            per_tx_limit: 0,
            daily_limit: 0,
            allowed_merchants: Vec::new(&env),
            expires_at: 0,
        }
    };

    let register_time = if registered && policy.expires_at != 0 && policy.expires_at <= now {
        policy.expires_at - 1
    } else {
        now
    };
    env.ledger().set_timestamp(register_time);
    let contract_id = env.register(OrbitGuardPolicy, (owner.clone(), token.clone()));
    let client = OrbitGuardPolicyClient::new(&env, &contract_id);

    if registered {
        client.register_agent(&agent, &policy);
    }
    if vector["paused"].as_bool().unwrap() {
        client.set_paused(&true);
    }

    // Vault balance via SAC mint to the contract address.
    if vault_balance > 0 {
        StellarAssetClient::new(&env, &token).mint(&contract_id, &vault_balance);
    }

    // Inject the daily spend bucket exactly as the vector describes.
    if spent_today != 0 {
        env.as_contract(&contract_id, || {
            env.storage().persistent().set(
                &DataKey::DailySpend(agent.clone()),
                &DailySpend {
                    day: spent_day,
                    spent: spent_today,
                },
            );
        });
    }

    env.ledger().set_timestamp(now);

    let request = &vector["request"];
    let req_agent = addr_for(request["agent"].as_str().unwrap());
    let merchant = addr_for(request["merchant"].as_str().unwrap());
    let amount = parse_i128(&request["amount"]);
    let expect = &vector["expect"];

    if let Some(error_name) = expect["error"].as_str() {
        let preview = client.try_preview_spend(&req_agent, &merchant, &amount);
        let result = client.try_spend(&req_agent, &merchant, &amount);
        assert_eq!(preview, result, "[{id}] preview and spend errors differ");
        let expected_error = match error_name {
            "InvalidAmount" => Error::InvalidAmount,
            other => panic!("[{id}] unsupported expected error {other}"),
        };
        assert_eq!(result, Err(Ok(expected_error)), "[{id}] expected Err({error_name})");

        // Nothing moved and nothing was counted for argument errors.
        let token_client = TokenClient::new(&env, &token);
        assert_eq!(token_client.balance(&merchant), 0, "[{id}] merchant paid on error");
        assert_eq!(token_client.balance(&contract_id), vault_balance, "[{id}] vault changed on error");
        assert_eq!(client.get_stats().approved_count, 0, "[{id}] approved count");
        assert_eq!(client.get_stats().denied_count, 0, "[{id}] denied count");
        return;
    }

    let preview = client.preview_spend(&req_agent, &merchant, &amount);
    let receipt = client.spend(&req_agent, &merchant, &amount);
    assert_eq!(preview, receipt, "[{id}] preview and spend differ");

    let expect_approved = expect["approved"].as_bool().unwrap();
    let expect_reason = match expect["reason"].as_str().unwrap() {
        "None" => DenyReason::None,
        "VaultPaused" => DenyReason::VaultPaused,
        "AgentNotRegistered" => DenyReason::AgentNotRegistered,
        "AgentRevoked" => DenyReason::AgentRevoked,
        "PolicyExpired" => DenyReason::PolicyExpired,
        "MerchantNotAllowed" => DenyReason::MerchantNotAllowed,
        "AmountExceedsPerTx" => DenyReason::AmountExceedsPerTx,
        "AmountExceedsDailyLimit" => DenyReason::AmountExceedsDailyLimit,
        "VaultInsufficient" => DenyReason::VaultInsufficient,
        other => panic!("[{id}] unsupported expected reason {other}"),
    };
    let expect_spent = parse_i128(&expect["spent_today"]);
    let expect_remaining = parse_i128(&expect["daily_remaining"]);
    let expect_day = expect["day"].as_u64().unwrap();

    assert_eq!(receipt.approved, expect_approved, "[{id}] approved");
    assert_eq!(receipt.reason, expect_reason, "[{id}] reason");
    assert_eq!(receipt.spent_today, expect_spent, "[{id}] spent_today");
    assert_eq!(receipt.daily_remaining, expect_remaining, "[{id}] daily_remaining");
    assert_eq!(receipt.day, expect_day, "[{id}] day");

    let token_client = TokenClient::new(&env, &token);
    let stats = client.get_stats();
    if expect_approved {
        assert_eq!(token_client.balance(&merchant), amount, "[{id}] merchant balance");
        assert_eq!(token_client.balance(&contract_id), vault_balance - amount, "[{id}] vault balance");
        assert_eq!(stats.approved_count, 1, "[{id}] approved count");
        assert_eq!(stats.denied_count, 0, "[{id}] denied count");
        assert_eq!(stats.total_spent, amount, "[{id}] total spent");
        let daily = client.get_daily_spend(&req_agent);
        assert_eq!(daily.day, expect_day, "[{id}] stored bucket day");
        assert_eq!(daily.spent, expect_spent, "[{id}] stored bucket spent");
    } else {
        assert_eq!(token_client.balance(&merchant), 0, "[{id}] merchant paid on denial");
        assert_eq!(token_client.balance(&contract_id), vault_balance, "[{id}] vault changed on denial");
        assert_eq!(stats.approved_count, 0, "[{id}] approved count");
        assert_eq!(stats.denied_count, 1, "[{id}] denied count");
        assert_eq!(stats.total_spent, 0, "[{id}] total spent");
    }
}

// ---------------------------------------------------------------------------
// v5 — single-use capabilities, nonce nullifiers and intent binding
// ---------------------------------------------------------------------------

/// Deterministic 32-byte value from a label (cap_id / intent stand-in in tests).
fn label_hash(env: &Env, label: &str) -> BytesN<32> {
    let mut bytes = [0u8; 32];
    for (i, b) in label.as_bytes().iter().enumerate() {
        bytes[i % 32] = bytes[i % 32]
            .wrapping_add(*b)
            .wrapping_add(i as u8);
    }
    bytes[0] = bytes[0].wrapping_add(0x5a);
    BytesN::from_array(env, &bytes)
}

/// Parse a 64-character lowercase/uppercase hex string into a 32-byte hash.
fn parse_hex_hash(env: &Env, hex: &str) -> BytesN<32> {
    assert_eq!(hex.len(), 64, "intent_hash must be 64 hex chars");
    let raw = hex.as_bytes();
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        let hi = (raw[i * 2] as char).to_digit(16).expect("hex") as u8;
        let lo = (raw[i * 2 + 1] as char).to_digit(16).expect("hex") as u8;
        bytes[i] = (hi << 4) | lo;
    }
    BytesN::from_array(env, &bytes)
}

#[test]
fn capability_registration_validates_and_is_owner_only() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let wrong_token = Address::generate(&h.env);
    let cap_id = label_hash(&h.env, "cap-reg-1");
    let intent = label_hash(&h.env, "intent-reg-1");
    h.env.ledger().set_sequence_number(500);

    assert_eq!(
        client.try_register_capability(&cap_id, &agent, &merchant, &h.token, &0, &600u32, &intent),
        Err(Ok(Error::InvalidCapability))
    );
    assert_eq!(
        client.try_register_capability(&cap_id, &agent, &merchant, &h.token, &(4 * XLM), &500u32, &intent),
        Err(Ok(Error::InvalidCapability))
    );
    assert_eq!(
        client.try_register_capability(&cap_id, &agent, &merchant, &wrong_token, &(4 * XLM), &600u32, &intent),
        Err(Ok(Error::InvalidCapability))
    );

    let cap = client.register_capability(&cap_id, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent);
    let reg_events = h.env.events().all();
    assert_eq!(cap.agent, agent);
    assert_eq!(cap.merchant, merchant);
    assert_eq!(cap.token, h.token);
    assert_eq!(cap.max_amount, 4 * XLM);
    assert_eq!(cap.expiry_ledger, 600);
    assert_eq!(cap.intent_hash, intent);
    assert!(cap.active);
    let expected = CapabilityRegistered {
        cap_id: cap_id.clone(),
        agent: agent.clone(),
        merchant: merchant.clone(),
        max_amount: 4 * XLM,
        expiry_ledger: 600,
        intent_hash: intent.clone(),
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(reg_events.events().contains(&expected));
    assert_eq!(client.get_capability(&cap_id), Some(cap.clone()));
    assert_eq!(
        client.try_register_capability(&cap_id, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent),
        Err(Ok(Error::CapabilityAlreadyExists))
    );

    // No auth mocked: owner-only capability entry points must fail.
    let env2 = Env::default();
    env2.ledger().set_sequence_number(500);
    let owner2 = Address::generate(&env2);
    let sac2 = env2.register_stellar_asset_contract_v2(owner2.clone());
    let token2 = sac2.address();
    let contract2 = env2.register(OrbitGuardPolicy, (owner2, token2.clone()));
    let client2 = OrbitGuardPolicyClient::new(&env2, &contract2);
    let agent2 = Address::generate(&env2);
    let merchant2 = Address::generate(&env2);
    let cap2 = label_hash(&env2, "cap-auth");
    let intent2 = label_hash(&env2, "intent-auth");
    assert!(client2
        .try_register_capability(&cap2, &agent2, &merchant2, &token2, &XLM, &600u32, &intent2)
        .is_err());
    assert!(client2.try_revoke_capability(&cap2).is_err());
}

#[test]
fn capability_spend_consumes_nullifier_and_blocks_replay() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let cap_id = label_hash(&h.env, "cap-replay");
    let intent = label_hash(&h.env, "intent-replay");
    client.register_capability(&cap_id, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent);

    let receipt = client.spend_with_capability(&agent, &merchant, &(2 * XLM), &cap_id, &intent);
    let spend_events = h.env.events().all();
    assert!(receipt.approved);
    assert_eq!(receipt.reason, DenyReason::None);
    assert_eq!(receipt.spent_today, 2 * XLM);
    assert_eq!(receipt.daily_remaining, 8 * XLM);
    assert_eq!(h.balance(&merchant), 2 * XLM);
    assert_eq!(client.vault_balance(), 48 * XLM);
    assert!(client.is_nullifier_consumed(&cap_id));
    assert_eq!(client.get_nullifier(&cap_id).unwrap().consumed_ledger, 500);
    assert_eq!(client.get_stats().approved_count, 1);
    let spent_event = CapabilitySpent {
        agent: agent.clone(),
        cap_id: cap_id.clone(),
        merchant: merchant.clone(),
        amount: 2 * XLM,
        intent_hash: intent.clone(),
        consumed_ledger: 500,
        spent_today: 2 * XLM,
        daily_remaining: 8 * XLM,
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(spend_events.events().contains(&spent_event));

    // Second redemption of the same cap_id: deterministic deny, no token move.
    let replay = client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent);
    let replay_events = h.env.events().all();
    assert!(!replay.approved);
    assert_eq!(replay.reason, DenyReason::CapabilityReplayed);
    assert_eq!(h.balance(&merchant), 2 * XLM);
    assert_eq!(client.vault_balance(), 48 * XLM);
    assert_eq!(client.get_stats().denied_count, 1);
    assert_eq!(client.get_stats().approved_count, 1);
    assert_eq!(client.get_daily_spend(&agent).spent, 2 * XLM);
    assert_eq!(client.get_nullifier(&cap_id).unwrap().consumed_ledger, 500);
    let denied_event = CapabilityDenied {
        agent: agent.clone(),
        cap_id: cap_id.clone(),
        merchant: merchant.clone(),
        amount: XLM,
        reason: DenyReason::CapabilityReplayed,
        intent_hash: intent.clone(),
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(replay_events.events().contains(&denied_event));
}

#[test]
fn capability_intent_swap_rejected_under_cap_same_merchant() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let cap_id = label_hash(&h.env, "cap-intent");
    let intent_a = label_hash(&h.env, "intent-price-10");
    let intent_b = label_hash(&h.env, "intent-price-40");
    client.register_capability(&cap_id, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent_a);

    // Same allowlisted merchant, amount below the 4 XLM cap, but swapped intent hash.
    let swapped = client.spend_with_capability(&agent, &merchant, &(2 * XLM), &cap_id, &intent_b);
    assert!(!swapped.approved);
    assert_eq!(swapped.reason, DenyReason::IntentMismatch);
    assert!(!client.is_nullifier_consumed(&cap_id));
    assert_eq!(h.balance(&merchant), 0);
    assert_eq!(client.vault_balance(), 50 * XLM);
    assert_eq!(client.get_stats().denied_count, 1);
    assert!(client.get_capability(&cap_id).unwrap().active);

    // The exact authorized intent still succeeds once.
    let ok = client.spend_with_capability(&agent, &merchant, &(2 * XLM), &cap_id, &intent_a);
    assert!(ok.approved);
    assert_eq!(h.balance(&merchant), 2 * XLM);
}

#[test]
fn capability_expiry_boundary_and_revocation() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let cap_id = label_hash(&h.env, "cap-expiry");
    let intent = label_hash(&h.env, "intent-expiry");
    client.register_capability(&cap_id, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent);

    // Expiry is inclusive: ledger == expiry_ledger is still valid.
    let boundary_id = label_hash(&h.env, "cap-boundary");
    client.register_capability(&boundary_id, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent);
    h.env.ledger().set_sequence_number(600);
    let at_boundary = client.spend_with_capability(&agent, &merchant, &XLM, &boundary_id, &intent);
    assert!(at_boundary.approved);

    h.env.ledger().set_sequence_number(601);
    let expired = client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent);
    assert!(!expired.approved);
    assert_eq!(expired.reason, DenyReason::CapabilityExpired);
    assert!(!client.is_nullifier_consumed(&cap_id));

    // Revocation keeps the record and returns CapabilityRevoked.
    let cap2 = label_hash(&h.env, "cap-revoke");
    client.register_capability(&cap2, &agent, &merchant, &h.token, &(4 * XLM), &700u32, &intent);
    client.revoke_capability(&cap2);
    let revoke_events = h.env.events().all();
    let revoked_event = CapabilityRevoked {
        cap_id: cap2.clone(),
        agent: agent.clone(),
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(revoke_events.events().contains(&revoked_event));
    assert!(!client.get_capability(&cap2).unwrap().active);
    let revoked = client.spend_with_capability(&agent, &merchant, &XLM, &cap2, &intent);
    assert!(!revoked.approved);
    assert_eq!(revoked.reason, DenyReason::CapabilityRevoked);
    assert_eq!(
        client.try_revoke_capability(&label_hash(&h.env, "cap-missing")),
        Err(Ok(Error::CapabilityNotFound))
    );
}

#[test]
fn capability_cross_agent_hijack_and_merchant_binding() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let other_agent = Address::generate(&h.env);
    let merchant_a = Address::generate(&h.env);
    let merchant_b = Address::generate(&h.env);
    h.mint(&h.owner, 50 * XLM);
    client.deposit(&(50 * XLM));
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant_a.clone(), merchant_b.clone()]);
    client.register_agent(&agent, &policy);
    client.register_agent(&other_agent, &policy);
    h.env.ledger().set_sequence_number(500);
    let intent = label_hash(&h.env, "intent-bind");

    // Capability issued for `other_agent`; `agent` tries to redeem it.
    let cap_other = label_hash(&h.env, "cap-agent");
    client.register_capability(&cap_other, &other_agent, &merchant_a, &h.token, &(4 * XLM), &600u32, &intent);
    let hijack = client.spend_with_capability(&agent, &merchant_a, &XLM, &cap_other, &intent);
    assert!(!hijack.approved);
    assert_eq!(hijack.reason, DenyReason::CapabilityAgentMismatch);
    assert!(!client.is_nullifier_consumed(&cap_other));

    // Capability bound to merchant_b; request pays merchant_a.
    let cap_merchant = label_hash(&h.env, "cap-merchant");
    client.register_capability(&cap_merchant, &agent, &merchant_b, &h.token, &(4 * XLM), &600u32, &intent);
    let wrong_merchant = client.spend_with_capability(&agent, &merchant_a, &XLM, &cap_merchant, &intent);
    assert!(!wrong_merchant.approved);
    assert_eq!(wrong_merchant.reason, DenyReason::CapabilityMerchantMismatch);

    // The merchant-bound capability works for merchant_b.
    let ok = client.spend_with_capability(&agent, &merchant_b, &XLM, &cap_merchant, &intent);
    assert!(ok.approved);
    assert_eq!(h.balance(&merchant_b), XLM);
    assert_eq!(h.balance(&merchant_a), 0);
}

#[test]
fn capability_amount_max_and_base_policy_still_enforced() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let unlisted = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let intent = label_hash(&h.env, "intent-amount");
    let cap = label_hash(&h.env, "cap-amount");
    client.register_capability(&cap, &agent, &merchant, &h.token, &(3 * XLM), &600u32, &intent);

    let over = client.spend_with_capability(&agent, &merchant, &(4 * XLM), &cap, &intent);
    assert!(!over.approved);
    assert_eq!(over.reason, DenyReason::CapabilityAmountExceeds);
    assert!(!client.is_nullifier_consumed(&cap));
    let exact = client.spend_with_capability(&agent, &merchant, &(3 * XLM), &cap, &intent);
    assert!(exact.approved);

    // Capability max above the request, but the base per-tx limit (5 XLM) is lower.
    let cap_tx = label_hash(&h.env, "cap-per-tx");
    client.register_capability(&cap_tx, &agent, &merchant, &h.token, &(10 * XLM), &600u32, &intent);
    let over_tx = client.spend_with_capability(&agent, &merchant, &(6 * XLM), &cap_tx, &intent);
    assert!(!over_tx.approved);
    assert_eq!(over_tx.reason, DenyReason::AmountExceedsPerTx);

    // Capability bound to an unlisted merchant: binding passes, allowlist denies.
    let cap_unlisted = label_hash(&h.env, "cap-unlisted");
    client.register_capability(&cap_unlisted, &agent, &unlisted, &h.token, &(2 * XLM), &600u32, &intent);
    let not_allowed = client.spend_with_capability(&agent, &unlisted, &XLM, &cap_unlisted, &intent);
    assert!(!not_allowed.approved);
    assert_eq!(not_allowed.reason, DenyReason::MerchantNotAllowed);
    assert!(!client.is_nullifier_consumed(&cap_unlisted));
}

#[test]
fn capability_not_found_and_token_mismatch() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let intent = label_hash(&h.env, "intent-token");

    let missing = label_hash(&h.env, "cap-missing");
    let not_found = client.spend_with_capability(&agent, &merchant, &XLM, &missing, &intent);
    assert!(!not_found.approved);
    assert_eq!(not_found.reason, DenyReason::CapabilityNotFound);

    // Inject a record whose token is not the vault token (registration would reject it).
    let wrong_token_cap = label_hash(&h.env, "cap-wrong-token");
    let other_token = Address::generate(&h.env);
    h.env.as_contract(&h.contract_id, || {
        h.env.storage().persistent().set(
            &DataKey::Capability(wrong_token_cap.clone()),
            &Capability {
                agent: agent.clone(),
                merchant: merchant.clone(),
                token: other_token,
                max_amount: 4 * XLM,
                expiry_ledger: 600,
                intent_hash: intent.clone(),
                active: true,
            },
        );
    });
    let mismatch = client.spend_with_capability(&agent, &merchant, &XLM, &wrong_token_cap, &intent);
    assert!(!mismatch.approved);
    assert_eq!(mismatch.reason, DenyReason::CapabilityTokenMismatch);
    assert!(!client.is_nullifier_consumed(&wrong_token_cap));
}

#[test]
fn capability_preview_is_pure_and_spend_requires_agent_auth() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let intent = label_hash(&h.env, "intent-preview");
    let cap = label_hash(&h.env, "cap-preview");
    client.register_capability(&cap, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent);

    let preview = client.preview_spend_with_capability(&agent, &merchant, &(2 * XLM), &cap, &intent);
    assert!(preview.approved);
    assert!(!client.is_nullifier_consumed(&cap));
    assert_eq!(h.balance(&merchant), 0);
    assert_eq!(client.get_stats().approved_count, 0);

    let spent = client.spend_with_capability(&agent, &merchant, &(2 * XLM), &cap, &intent);
    assert!(spent.approved);
    let after = client.preview_spend_with_capability(&agent, &merchant, &(2 * XLM), &cap, &intent);
    assert!(!after.approved);
    assert_eq!(after.reason, DenyReason::CapabilityReplayed);
    assert_eq!(
        client.try_preview_spend_with_capability(&agent, &merchant, &0, &cap, &intent),
        Err(Ok(Error::InvalidAmount))
    );

    // Fresh no-auth environment: preview needs no auth, spend/register require it.
    let env2 = Env::default();
    env2.ledger().set_sequence_number(500);
    env2.ledger().set_timestamp(T0);
    let owner2 = Address::generate(&env2);
    let sac2 = env2.register_stellar_asset_contract_v2(owner2.clone());
    let token2 = sac2.address();
    let contract2 = env2.register(OrbitGuardPolicy, (owner2, token2.clone()));
    let client2 = OrbitGuardPolicyClient::new(&env2, &contract2);
    let agent2 = Address::generate(&env2);
    let merchant2 = Address::generate(&env2);
    let cap2 = label_hash(&env2, "cap-preview-auth");
    let intent2 = label_hash(&env2, "intent-preview-auth");
    let preview2 = client2.preview_spend_with_capability(&agent2, &merchant2, &XLM, &cap2, &intent2);
    assert!(!preview2.approved);
    assert_eq!(preview2.reason, DenyReason::AgentNotRegistered);
    assert!(client2
        .try_spend_with_capability(&agent2, &merchant2, &XLM, &cap2, &intent2)
        .is_err());
    assert!(client2
        .try_register_capability(&cap2, &agent2, &merchant2, &token2, &XLM, &600u32, &intent2)
        .is_err());
}

#[test]
fn short_grant_and_marker_remain_persistent_through_expiry() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    let intent = label_hash(&h.env, "intent-ttl");
    let cap = label_hash(&h.env, "cap-ttl");
    client.register_capability(&cap, &agent, &merchant, &h.token, &(4 * XLM), &600u32, &intent);
    client.spend_with_capability(&agent, &merchant, &XLM, &cap, &intent);

    let (cap_ttl, nullifier_ttl) = h.env.as_contract(&h.contract_id, || {
        (
            h.env.storage().persistent().get_ttl(&DataKey::Capability(cap.clone())),
            h.env.storage().persistent().get_ttl(&DataKey::Nullifier(cap.clone())),
        )
    });
    assert_eq!(cap_ttl, DAY_IN_LEDGERS);
    assert_eq!(nullifier_ttl, DAY_IN_LEDGERS);
    h.env.ledger().set_sequence_number(600);
    let repeat = client.spend_with_capability(&agent, &merchant, &XLM, &cap, &intent);
    assert_eq!(repeat.reason, DenyReason::CapabilityReplayed);
    assert_eq!(h.balance(&merchant), XLM);
}

/// Every vector in `shared/capability_parity_vectors.json` is executed through
/// the real contract (`spend_with_capability`). The Python state machine runs
/// the very same file (tests/python/test_framework_core.py).
#[test]
fn capability_parity_vectors_match_contract() {
    let raw = include_str!("../../../shared/capability_parity_vectors.json");
    let doc: serde_json::Value = serde_json::from_str(raw).expect("valid capability parity vectors json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    check_vector_inventory(&doc, vectors, 25);
    for vector in vectors {
        run_capability_parity_vector(vector);
    }
}

fn run_capability_parity_vector(vector: &serde_json::Value) {
    let id = vector["id"].as_str().expect("vector id");
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let other_agent = Address::generate(&env);
    let merchant_a = Address::generate(&env);
    let merchant_b = Address::generate(&env);
    let other_token = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token = sac.address();

    let addr_for = |label: &str| -> Address {
        match label {
            "owner" => owner.clone(),
            "agent" => agent.clone(),
            "other_agent" => other_agent.clone(),
            "merchant_a" => merchant_a.clone(),
            "merchant_b" => merchant_b.clone(),
            "other_token" => other_token.clone(),
            other => panic!("[{id}] unknown address label {other}"),
        }
    };
    let token_for = |label: &str| -> Address {
        match label {
            "vault_token" => token.clone(),
            "other_token" => other_token.clone(),
            other => panic!("[{id}] unknown token label {other}"),
        }
    };

    let registered = vector["registered"].as_bool().unwrap();
    let paused = vector["paused"].as_bool().unwrap();
    let now = vector["now"].as_u64().unwrap();
    let ledger = u32::try_from(vector["ledger"].as_u64().unwrap()).expect("ledger must fit u32");
    let vault_balance = parse_i128(&vector["vault_balance"]);
    let spent_today = parse_i128(&vector["spent_today"]);
    let spent_day = vector["spent_day"].as_u64().unwrap();
    let policy_json = &vector["policy"];

    let policy = if registered {
        let allowed_json = policy_json["allowed_merchants"].as_array().unwrap();
        let mut allowed = Vec::new(&env);
        for m in allowed_json {
            allowed.push_back(addr_for(m.as_str().unwrap()));
        }
        Policy {
            active: policy_json["active"].as_bool().unwrap(),
            per_tx_limit: parse_i128(&policy_json["per_tx_limit"]),
            daily_limit: parse_i128(&policy_json["daily_limit"]),
            allowed_merchants: allowed,
            expires_at: policy_json["expires_at"].as_u64().unwrap(),
        }
    } else {
        Policy {
            active: false,
            per_tx_limit: 0,
            daily_limit: 0,
            allowed_merchants: Vec::new(&env),
            expires_at: 0,
        }
    };

    let register_time = if registered && policy.expires_at != 0 && policy.expires_at <= now {
        policy.expires_at - 1
    } else {
        now
    };
    env.ledger().set_timestamp(register_time);
    env.ledger().set_sequence_number(ledger);
    let contract_id = env.register(OrbitGuardPolicy, (owner.clone(), token.clone()));
    let client = OrbitGuardPolicyClient::new(&env, &contract_id);
    if registered {
        client.register_agent(&agent, &policy);
    }
    if paused {
        client.set_paused(&true);
    }
    if vault_balance > 0 {
        StellarAssetClient::new(&env, &token).mint(&contract_id, &vault_balance);
    }
    if spent_today != 0 {
        env.as_contract(&contract_id, || {
            env.storage().persistent().set(
                &DataKey::DailySpend(agent.clone()),
                &DailySpend {
                    day: spent_day,
                    spent: spent_today,
                },
            );
        });
    }
    env.ledger().set_timestamp(now);
    env.ledger().set_sequence_number(ledger);

    let cap_registered = vector["capability_registered"].as_bool().unwrap();
    let cap_json = &vector["capability"];
    let request = &vector["request"];
    let req_cap_id = label_hash(&env, request["cap_id"].as_str().unwrap());
    if cap_registered {
        let capability = Capability {
            agent: addr_for(cap_json["agent"].as_str().unwrap()),
            merchant: addr_for(cap_json["merchant"].as_str().unwrap()),
            token: token_for(cap_json["token"].as_str().unwrap()),
            max_amount: parse_i128(&cap_json["max_amount"]),
            expiry_ledger: u32::try_from(cap_json["expiry_ledger"].as_u64().unwrap()).expect("expiry must fit u32"),
            intent_hash: parse_hex_hash(&env, cap_json["intent_hash"].as_str().unwrap()),
            active: cap_json["active"].as_bool().unwrap(),
        };
        let cap_id = label_hash(&env, cap_json["cap_id"].as_str().unwrap());
        env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .set(&DataKey::Capability(cap_id.clone()), &capability);
        });
        if vector["nullifier_consumed"].as_bool().unwrap() {
            env.as_contract(&contract_id, || {
                env.storage().persistent().set(
                    &DataKey::Nullifier(cap_id.clone()),
                    &ConsumedNullifier {
                        consumed_ledger: ledger.saturating_sub(1),
                        consumed_at: now.saturating_sub(5),
                    },
                );
            });
        }
    }

    let req_agent = addr_for(request["agent"].as_str().unwrap());
    let merchant = addr_for(request["merchant"].as_str().unwrap());
    let amount = parse_i128(&request["amount"]);
    let intent_hash = parse_hex_hash(&env, request["intent_hash"].as_str().unwrap());
    let expect = &vector["expect"];
    let token_client = TokenClient::new(&env, &token);

    if let Some(error_name) = expect["error"].as_str() {
        let preview = client.try_preview_spend_with_capability(&req_agent, &merchant, &amount, &req_cap_id, &intent_hash);
        let result = client.try_spend_with_capability(&req_agent, &merchant, &amount, &req_cap_id, &intent_hash);
        assert_eq!(preview, result, "[{id}] preview and spend errors differ");
        let expected_error = match error_name {
            "InvalidAmount" => Error::InvalidAmount,
            other => panic!("[{id}] unsupported expected error {other}"),
        };
        assert_eq!(result, Err(Ok(expected_error)), "[{id}] expected Err({error_name})");
        assert!(!client.is_nullifier_consumed(&req_cap_id), "[{id}] nullifier on error");
        assert_eq!(token_client.balance(&merchant), 0, "[{id}] merchant paid on error");
        assert_eq!(token_client.balance(&contract_id), vault_balance, "[{id}] vault changed on error");
        assert_eq!(client.get_stats().approved_count, 0, "[{id}] approved count");
        assert_eq!(client.get_stats().denied_count, 0, "[{id}] denied count");
        return;
    }

    let preview = client.preview_spend_with_capability(&req_agent, &merchant, &amount, &req_cap_id, &intent_hash);
    let receipt = client.spend_with_capability(&req_agent, &merchant, &amount, &req_cap_id, &intent_hash);
    assert_eq!(preview, receipt, "[{id}] preview and spend differ");
    let expect_reason = match expect["reason"].as_str().unwrap() {
        "None" => DenyReason::None,
        "VaultPaused" => DenyReason::VaultPaused,
        "AgentNotRegistered" => DenyReason::AgentNotRegistered,
        "AgentRevoked" => DenyReason::AgentRevoked,
        "PolicyExpired" => DenyReason::PolicyExpired,
        "MerchantNotAllowed" => DenyReason::MerchantNotAllowed,
        "AmountExceedsPerTx" => DenyReason::AmountExceedsPerTx,
        "AmountExceedsDailyLimit" => DenyReason::AmountExceedsDailyLimit,
        "VaultInsufficient" => DenyReason::VaultInsufficient,
        "CapabilityNotFound" => DenyReason::CapabilityNotFound,
        "CapabilityRevoked" => DenyReason::CapabilityRevoked,
        "CapabilityExpired" => DenyReason::CapabilityExpired,
        "CapabilityReplayed" => DenyReason::CapabilityReplayed,
        "IntentMismatch" => DenyReason::IntentMismatch,
        "CapabilityAgentMismatch" => DenyReason::CapabilityAgentMismatch,
        "CapabilityMerchantMismatch" => DenyReason::CapabilityMerchantMismatch,
        "CapabilityTokenMismatch" => DenyReason::CapabilityTokenMismatch,
        "CapabilityAmountExceeds" => DenyReason::CapabilityAmountExceeds,
        "AgentQuarantined" => DenyReason::AgentQuarantined,
        "CapabilityParentRevoked" => DenyReason::CapabilityParentRevoked,
        "CanaryTriggered" => DenyReason::CanaryTriggered,
        other => panic!("[{id}] unsupported expected reason {other}"),
    };
    let expect_approved = expect["approved"].as_bool().unwrap();
    assert_eq!(receipt.approved, expect_approved, "[{id}] approved");
    assert_eq!(receipt.reason, expect_reason, "[{id}] reason");
    assert_eq!(receipt.spent_today, parse_i128(&expect["spent_today"]), "[{id}] spent_today");
    assert_eq!(
        receipt.daily_remaining,
        parse_i128(&expect["daily_remaining"]),
        "[{id}] daily_remaining"
    );
    assert_eq!(receipt.day, expect["day"].as_u64().unwrap(), "[{id}] day");
    assert_eq!(
        client.is_nullifier_consumed(&req_cap_id),
        expect["nullifier_after"].as_bool().unwrap(),
        "[{id}] nullifier_after"
    );

    let stats = client.get_stats();
    if expect_approved {
        assert_eq!(token_client.balance(&merchant), amount, "[{id}] merchant balance");
        assert_eq!(token_client.balance(&contract_id), vault_balance - amount, "[{id}] vault balance");
        assert_eq!(stats.approved_count, 1, "[{id}] approved count");
        assert_eq!(stats.denied_count, 0, "[{id}] denied count");
        assert_eq!(stats.total_spent, amount, "[{id}] total spent");
        assert_eq!(
            client.get_nullifier(&req_cap_id).unwrap().consumed_ledger,
            ledger,
            "[{id}] consumed ledger"
        );
    } else {
        assert_eq!(token_client.balance(&merchant), 0, "[{id}] merchant paid on denial");
        assert_eq!(token_client.balance(&contract_id), vault_balance, "[{id}] vault changed on denial");
        assert_eq!(stats.approved_count, 0, "[{id}] approved count");
        assert_eq!(stats.denied_count, 1, "[{id}] denied count");
        assert_eq!(stats.total_spent, 0, "[{id}] total spent");
    }
}

// ---------------------------------------------------------------------------
// v6 — autonomous non-silent circuit breaker & budget-conserving A2A delegation
// ---------------------------------------------------------------------------

#[test]
fn circuit_breaker_auto_quarantines_after_consecutive_denials_and_owner_clears() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let rogue = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    // Default state is disabled.
    let initial = client.get_circuit_breaker(&agent);
    assert_eq!(initial.max_consecutive_denials, 0);
    assert!(!initial.quarantined);

    // Arm the autonomous circuit breaker at 3 consecutive denials.
    let armed = client.configure_circuit_breaker(&agent, &3u32);
    let cfg_events = h.env.events().all();
    assert_eq!(armed.max_consecutive_denials, 3);
    assert!(!armed.quarantined);
    let cfg_expected = CircuitBreakerConfigured {
        agent: agent.clone(),
        max_consecutive_denials: 3,
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(cfg_events.events().contains(&cfg_expected));

    // Probe 1 & Probe 2: denied, streak increments, not yet quarantined.
    assert_eq!(
        client.spend(&agent, &rogue, &XLM).reason,
        DenyReason::MerchantNotAllowed
    );
    assert_eq!(client.get_circuit_breaker(&agent).consecutive_denials, 1);
    assert!(!client.get_circuit_breaker(&agent).quarantined);

    assert_eq!(
        client.spend(&agent, &merchant, &(9 * XLM)).reason,
        DenyReason::AmountExceedsPerTx
    );
    assert_eq!(client.get_circuit_breaker(&agent).consecutive_denials, 2);
    assert!(!client.get_circuit_breaker(&agent).quarantined);

    // Probe 3: trips autonomous on-chain quarantine!
    let probe3 = client.spend(&agent, &rogue, &(2 * XLM));
    let trip_events = h.env.events().all();
    assert!(!probe3.approved);
    assert_eq!(probe3.reason, DenyReason::MerchantNotAllowed);
    let trip_expected = AgentAutoQuarantined {
        agent: agent.clone(),
        consecutive_denials: 3,
        last_reason: DenyReason::MerchantNotAllowed,
        quarantined_at: T0,
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(trip_events.events().contains(&trip_expected));

    let tripped = client.get_circuit_breaker(&agent);
    assert!(tripped.quarantined);
    assert_eq!(tripped.consecutive_denials, 3);
    assert_eq!(tripped.total_denials, 3);
    assert_eq!(tripped.quarantined_at, T0);
    assert_eq!(tripped.last_deny_reason, DenyReason::MerchantNotAllowed);

    // Even a completely valid spend is now blocked by AgentQuarantined!
    let blocked = client.spend(&agent, &merchant, &XLM);
    assert!(!blocked.approved);
    assert_eq!(blocked.reason, DenyReason::AgentQuarantined);
    assert_eq!(h.balance(&merchant), 0);
    assert_eq!(client.preview_spend(&agent, &merchant, &XLM).reason, DenyReason::AgentQuarantined);

    // Owner clears quarantine -> agent can spend normally again.
    let cleared = client.clear_quarantine(&agent);
    let clear_events = h.env.events().all();
    assert!(!cleared.quarantined);
    assert_eq!(cleared.consecutive_denials, 0);
    let clear_expected = AgentQuarantineCleared {
        agent: agent.clone(),
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(clear_events.events().contains(&clear_expected));

    let resumed = client.spend(&agent, &merchant, &(2 * XLM));
    assert!(resumed.approved);
    assert_eq!(h.balance(&merchant), 2 * XLM);
}

#[test]
fn circuit_breaker_streak_resets_on_approved_spend_and_triggers_on_capability_denials() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let rogue = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);
    client.configure_circuit_breaker(&agent, &2u32);

    // 1 denial, then 1 approved spend -> streak resets to 0.
    assert_eq!(client.spend(&agent, &rogue, &XLM).reason, DenyReason::MerchantNotAllowed);
    assert_eq!(client.get_circuit_breaker(&agent).consecutive_denials, 1);
    assert!(client.spend(&agent, &merchant, &XLM).approved);
    assert_eq!(client.get_circuit_breaker(&agent).consecutive_denials, 0);
    assert!(!client.get_circuit_breaker(&agent).quarantined);

    // Now two IntentMismatch probes on a capability trip quarantine on-chain!
    let cap_id = label_hash(&h.env, "cap-cb");
    let intent_ok = label_hash(&h.env, "intent-ok");
    let intent_bad = label_hash(&h.env, "intent-bad");
    client.register_capability(&cap_id, &agent, &merchant, &h.token, &(3 * XLM), &600u32, &intent_ok);

    assert_eq!(
        client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent_bad).reason,
        DenyReason::IntentMismatch
    );
    assert_eq!(client.get_circuit_breaker(&agent).consecutive_denials, 1);
    assert_eq!(
        client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent_bad).reason,
        DenyReason::IntentMismatch
    );
    assert!(client.get_circuit_breaker(&agent).quarantined);

    // Even presenting the authentic intent_ok is now blocked by AgentQuarantined.
    let quarantined_cap = client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent_ok);
    assert!(!quarantined_cap.approved);
    assert_eq!(quarantined_cap.reason, DenyReason::AgentQuarantined);
    assert!(!client.is_nullifier_consumed(&cap_id));

    // Disabling the breaker (0) clears quarantine.
    let disabled = client.configure_circuit_breaker(&agent, &0u32);
    assert_eq!(disabled.max_consecutive_denials, 0);
    assert!(!disabled.quarantined);
    assert!(client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent_ok).approved);
}

#[test]
fn circuit_breaker_config_and_clear_require_owner_auth() {
    let h = Harness::new();
    let client = h.client();
    let unknown = Address::generate(&h.env);
    assert_eq!(
        client.try_configure_circuit_breaker(&unknown, &3u32),
        Err(Ok(Error::AgentNotFound))
    );
    assert_eq!(
        client.try_clear_quarantine(&unknown),
        Err(Ok(Error::AgentNotFound))
    );

    // Fresh no-auth environment: owner-only calls must fail.
    let env2 = Env::default();
    let owner2 = Address::generate(&env2);
    let sac2 = env2.register_stellar_asset_contract_v2(owner2.clone());
    let token2 = sac2.address();
    let contract2 = env2.register(OrbitGuardPolicy, (owner2, token2));
    let client2 = OrbitGuardPolicyClient::new(&env2, &contract2);
    let agent2 = Address::generate(&env2);
    assert!(client2.try_configure_circuit_breaker(&agent2, &3u32).is_err());
    assert!(client2.try_clear_quarantine(&agent2).is_err());
}

#[test]
fn a2a_delegation_requires_owner_opt_in_and_conserves_budget() {
    let h = Harness::new();
    let client = h.client();
    let planner = Address::generate(&h.env);
    let worker_a = Address::generate(&h.env);
    let worker_b = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.mint(&h.owner, 50 * XLM);
    client.deposit(&(50 * XLM));
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    client.register_agent(&planner, &policy);
    client.register_agent(&worker_a, &policy);
    client.register_agent(&worker_b, &policy);
    h.env.ledger().set_sequence_number(500);

    let root_cap = label_hash(&h.env, "cap-root-5xlm");
    let child_a = label_hash(&h.env, "cap-worker-a");
    let child_b = label_hash(&h.env, "cap-worker-b");
    let intent_root = label_hash(&h.env, "intent-root");
    let intent_a = label_hash(&h.env, "intent-worker-a");
    let intent_b = label_hash(&h.env, "intent-worker-b");

    client.register_capability(&root_cap, &planner, &merchant, &h.token, &(5 * XLM), &700u32, &intent_root);

    // Fail-safe default: delegation fails until owner explicitly opts the capability in.
    assert_eq!(
        client.try_delegate_capability(&root_cap, &child_a, &worker_a, &(2 * XLM), &650u32, &intent_a),
        Err(Ok(Error::DelegationNotAllowed))
    );

    // Owner enables delegation up to depth 2.
    let meta = client.enable_delegation(&root_cap, &2u32);
    let en_events = h.env.events().all();
    assert_eq!(meta.depth, 0);
    assert_eq!(meta.max_depth, 2);
    assert_eq!(meta.delegated_amount, 0);
    let en_expected = CapabilityDelegationEnabled {
        cap_id: root_cap.clone(),
        max_depth: 2,
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(en_events.events().contains(&en_expected));

    // Planner sub-delegates 2 XLM to worker_a and 2 XLM to worker_b (parent reduced 5 -> 3 -> 1 XLM).
    let cap_a = client.delegate_capability(&root_cap, &child_a, &worker_a, &(2 * XLM), &650u32, &intent_a);
    let del_events = h.env.events().all();
    assert_eq!(cap_a.agent, worker_a);
    assert_eq!(cap_a.max_amount, 2 * XLM);
    assert_eq!(cap_a.expiry_ledger, 650);
    let del_expected = CapabilityDelegated {
        parent_cap_id: root_cap.clone(),
        child_cap_id: child_a.clone(),
        parent_agent: planner.clone(),
        sub_agent: worker_a.clone(),
        merchant: merchant.clone(),
        child_max_amount: 2 * XLM,
        parent_remaining_amount: 3 * XLM,
        child_expiry_ledger: 650,
        depth: 1,
        child_intent_hash: intent_a.clone(),
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(del_events.events().contains(&del_expected));

    client.delegate_capability(&root_cap, &child_b, &worker_b, &(2 * XLM), &620u32, &intent_b);
    assert_eq!(client.get_capability(&root_cap).unwrap().max_amount, 1 * XLM);
    assert_eq!(client.get_delegation_meta(&root_cap).unwrap().delegated_amount, 4 * XLM);
    assert_eq!(client.get_delegation_meta(&child_a).unwrap().depth, 1);

    // Zero authority inflation: planner cannot spend 2 XLM anymore (only 1 XLM remains).
    let inflated = client.spend_with_capability(&planner, &merchant, &(2 * XLM), &root_cap, &intent_root);
    assert!(!inflated.approved);
    assert_eq!(inflated.reason, DenyReason::CapabilityAmountExceeds);

    // All three together can spend at most 2 + 2 + 1 = 5 XLM (exact conservation!).
    assert!(client.spend_with_capability(&worker_a, &merchant, &(2 * XLM), &child_a, &intent_a).approved);
    assert!(client.spend_with_capability(&worker_b, &merchant, &(2 * XLM), &child_b, &intent_b).approved);
    assert!(client.spend_with_capability(&planner, &merchant, &(1 * XLM), &root_cap, &intent_root).approved);
    assert_eq!(h.balance(&merchant), 5 * XLM);
    assert_eq!(client.vault_balance(), 45 * XLM);
}

#[test]
fn a2a_delegation_rejects_budget_inflation_expiry_extension_and_self_delegation() {
    let h = Harness::new();
    let client = h.client();
    let planner = Address::generate(&h.env);
    let worker = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&planner, &merchant, 50 * XLM);
    client.register_agent(&worker, &h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]));
    h.env.ledger().set_sequence_number(500);

    let root = label_hash(&h.env, "cap-bounds");
    let child = label_hash(&h.env, "cap-bounds-child");
    let intent = label_hash(&h.env, "intent-bounds");
    client.register_capability(&root, &planner, &merchant, &h.token, &(3 * XLM), &600u32, &intent);
    client.enable_delegation(&root, &1u32);

    // Exceeding MAX_DELEGATION_DEPTH fails.
    assert_eq!(
        client.try_enable_delegation(&root, &(MAX_DELEGATION_DEPTH + 1)),
        Err(Ok(Error::DelegationDepthExceeded))
    );
    // Self-delegation rejected.
    assert_eq!(
        client.try_delegate_capability(&root, &child, &planner, &XLM, &550u32, &intent),
        Err(Ok(Error::SelfDelegationNotAllowed))
    );
    // Budget inflation rejected (4 XLM > parent 3 XLM).
    assert_eq!(
        client.try_delegate_capability(&root, &child, &worker, &(4 * XLM), &550u32, &intent),
        Err(Ok(Error::DelegationExceedsParent))
    );
    // Expiry extension rejected (601 > parent 600).
    assert_eq!(
        client.try_delegate_capability(&root, &child, &worker, &XLM, &601u32, &intent),
        Err(Ok(Error::DelegationExceedsParent))
    );
    // Non-positive amount or already-expired child rejected.
    assert_eq!(
        client.try_delegate_capability(&root, &child, &worker, &0, &550u32, &intent),
        Err(Ok(Error::InvalidCapability))
    );
    assert_eq!(
        client.try_delegate_capability(&root, &child, &worker, &XLM, &500u32, &intent),
        Err(Ok(Error::InvalidCapability))
    );
}

#[test]
fn a2a_delegation_enforces_depth_limit_and_multi_hop_cascading_revocation() {
    let h = Harness::new();
    let client = h.client();
    let planner = Address::generate(&h.env);
    let worker = Address::generate(&h.env);
    let sub_worker = Address::generate(&h.env);
    let extra_worker = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.mint(&h.owner, 50 * XLM);
    client.deposit(&(50 * XLM));
    let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    client.register_agent(&planner, &policy);
    client.register_agent(&worker, &policy);
    client.register_agent(&sub_worker, &policy);
    client.register_agent(&extra_worker, &policy);
    h.env.ledger().set_sequence_number(500);

    let root = label_hash(&h.env, "cap-tree-root");
    let child = label_hash(&h.env, "cap-tree-child");
    let grand = label_hash(&h.env, "cap-tree-grand");
    let too_deep = label_hash(&h.env, "cap-tree-deep");
    let intent = label_hash(&h.env, "intent-tree");

    client.register_capability(&root, &planner, &merchant, &h.token, &(5 * XLM), &700u32, &intent);
    client.enable_delegation(&root, &2u32);
    client.delegate_capability(&root, &child, &worker, &(3 * XLM), &650u32, &intent);
    client.delegate_capability(&child, &grand, &sub_worker, &(2 * XLM), &620u32, &intent);

    // Depth 2 == max_depth 2 -> delegating to depth 3 must fail.
    assert_eq!(
        client.try_delegate_capability(&grand, &too_deep, &extra_worker, &XLM, &610u32, &intent),
        Err(Ok(Error::DelegationDepthExceeded))
    );

    // Owner revokes ONLY the root capability -> cascades immediately to child AND grandchild!
    client.revoke_capability(&root);

    let child_attempt = client.spend_with_capability(&worker, &merchant, &XLM, &child, &intent);
    assert!(!child_attempt.approved);
    assert_eq!(child_attempt.reason, DenyReason::CapabilityParentRevoked);

    let grand_attempt = client.spend_with_capability(&sub_worker, &merchant, &XLM, &grand, &intent);
    assert!(!grand_attempt.approved);
    assert_eq!(grand_attempt.reason, DenyReason::CapabilityParentRevoked);
    assert_eq!(h.balance(&merchant), 0);
}

#[test]
fn a2a_delegation_requires_parent_agent_auth_and_blocks_quarantined_or_consumed_parent() {
    let h = Harness::new();
    let client = h.client();
    let planner = Address::generate(&h.env);
    let worker = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let rogue = Address::generate(&h.env);
    h.funded_vault_with_agent(&planner, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);

    let cap_q = label_hash(&h.env, "cap-quar-parent");
    let child_q = label_hash(&h.env, "cap-quar-child");
    let intent = label_hash(&h.env, "intent-q");
    client.register_capability(&cap_q, &planner, &merchant, &h.token, &(4 * XLM), &600u32, &intent);
    client.enable_delegation(&cap_q, &1u32);

    // Trip quarantine on planner -> planner cannot launder authority via sub-delegation!
    client.configure_circuit_breaker(&planner, &1u32);
    assert_eq!(client.spend(&planner, &rogue, &XLM).reason, DenyReason::MerchantNotAllowed);
    assert!(client.get_circuit_breaker(&planner).quarantined);
    assert_eq!(
        client.try_delegate_capability(&cap_q, &child_q, &worker, &XLM, &580u32, &intent),
        Err(Ok(Error::DelegationNotAllowed))
    );

    // Clear quarantine and consume cap_q -> consumed capability cannot be delegated either!
    client.clear_quarantine(&planner);
    assert!(client.spend_with_capability(&planner, &merchant, &XLM, &cap_q, &intent).approved);
    assert_eq!(
        client.try_delegate_capability(&cap_q, &child_q, &worker, &XLM, &580u32, &intent),
        Err(Ok(Error::DelegationNotAllowed))
    );

    // Fresh no-auth environment: enable_delegation and delegate_capability require auth.
    let env2 = Env::default();
    env2.ledger().set_sequence_number(500);
    let owner2 = Address::generate(&env2);
    let sac2 = env2.register_stellar_asset_contract_v2(owner2.clone());
    let token2 = sac2.address();
    let contract2 = env2.register(OrbitGuardPolicy, (owner2, token2));
    let client2 = OrbitGuardPolicyClient::new(&env2, &contract2);
    let worker2 = Address::generate(&env2);
    let root2 = label_hash(&env2, "cap-noauth-root");
    let child2 = label_hash(&env2, "cap-noauth-child");
    let intent2 = label_hash(&env2, "intent-noauth");
    assert!(client2.try_enable_delegation(&root2, &1u32).is_err());
    assert!(client2
        .try_delegate_capability(&root2, &child2, &worker2, &XLM, &580u32, &intent2)
        .is_err());
}

#[test]
fn a2a_delegation_and_circuit_breaker_storage_ttls_are_extended() {
    let h = Harness::new();
    let client = h.client();
    let planner = Address::generate(&h.env);
    let worker = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&planner, &merchant, 50 * XLM);
    client.register_agent(&worker, &h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]));
    h.env.ledger().set_sequence_number(500);

    client.configure_circuit_breaker(&planner, &3u32);
    let root = label_hash(&h.env, "cap-ttl-root");
    let child = label_hash(&h.env, "cap-ttl-child");
    let intent = label_hash(&h.env, "intent-ttl-v6");
    client.register_capability(&root, &planner, &merchant, &h.token, &(4 * XLM), &600u32, &intent);
    client.enable_delegation(&root, &1u32);
    client.delegate_capability(&root, &child, &worker, &(2 * XLM), &580u32, &intent);

    let (cb_ttl, root_meta_ttl, child_meta_ttl) = h.env.as_contract(&h.contract_id, || {
        (
            h.env.storage().persistent().get_ttl(&DataKey::CircuitBreaker(planner.clone())),
            h.env.storage().persistent().get_ttl(&DataKey::DelegationMeta(root.clone())),
            h.env.storage().persistent().get_ttl(&DataKey::DelegationMeta(child.clone())),
        )
    });
    assert_eq!(cb_ttl, BUMP_TO);
    assert_eq!(root_meta_ttl, BUMP_TO);
    assert_eq!(child_meta_ttl, BUMP_TO);
}

// ---------------------------------------------------------------------------
// v7 — canary capability trap, O(1) cryptographic audit hash-chain,
//      guardian role, timelocked upgrades, and 2,000-step 5-invariant fuzzer
// ---------------------------------------------------------------------------

fn recompute_audit_head(
    env: &Env,
    prev_head: &BytesN<32>,
    seq: u64,
    ledger: u32,
    timestamp: u64,
    event_kind: u32,
    reason: DenyReason,
    amount: i128,
    cap_id: &BytesN<32>,
    agent: &Address,
    merchant: &Address,
) -> BytesN<32> {
    let agent_hash: BytesN<32> = env.crypto().sha256(&agent.to_xdr(env)).to_bytes();
    let merchant_hash: BytesN<32> = env.crypto().sha256(&merchant.to_xdr(env)).to_bytes();
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_slice(env, b"SF_AUDIT_V1"));
    preimage.append(&Bytes::from_slice(env, &prev_head.to_array()));
    preimage.append(&Bytes::from_slice(env, &seq.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &ledger.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &timestamp.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &event_kind.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &(reason as u32).to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &amount.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &cap_id.to_array()));
    preimage.append(&Bytes::from_slice(env, &agent_hash.to_array()));
    preimage.append(&Bytes::from_slice(env, &merchant_hash.to_array()));
    env.crypto().sha256(&preimage).to_bytes()
}

#[test]
fn canary_capability_traps_agent_with_zero_payout_and_immediate_quarantine() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let decoy_merchant = Address::generate(&h.env);
    let worker = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(500);

    // Note: circuit breaker is NOT even armed (max_consecutive_denials == 0).
    // A canary trap must still quarantine immediately on the first touch!
    assert_eq!(client.get_circuit_breaker(&agent).max_consecutive_denials, 0);

    let real_cap = label_hash(&h.env, "cap-real-v7");
    let canary_cap = label_hash(&h.env, "cap-canary-v7");
    let real_intent = label_hash(&h.env, "intent-real-v7");
    let canary_intent = label_hash(&h.env, "intent-canary-v7");

    client.register_capability(
        &real_cap,
        &agent,
        &merchant,
        &h.token,
        &(3 * XLM),
        &600u32,
        &real_intent,
    );
    let canary = client.register_canary_capability(
        &canary_cap,
        &agent,
        &decoy_merchant,
        &h.token,
        &(5 * XLM),
        &600u32,
        &canary_intent,
    );
    let reg_events = h.env.events().all();
    assert_eq!(canary.agent, agent);
    assert!(client.is_canary_capability(&canary_cap));
    assert!(!client.is_canary_capability(&real_cap));
    assert!(!client.get_canary_meta(&canary_cap).unwrap().triggered);
    let reg_expected = CanaryCapabilityRegistered {
        cap_id: canary_cap.clone(),
        agent: agent.clone(),
        merchant: decoy_merchant.clone(),
        max_amount: 5 * XLM,
        expiry_ledger: 600,
        intent_hash: canary_intent.clone(),
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(reg_events.events().contains(&reg_expected));

    // Delegation of a canary capability is strictly forbidden.
    assert_eq!(
        client.try_enable_delegation(&canary_cap, &1u32),
        Err(Ok(Error::CanaryDelegationForbidden))
    );
    let child_id = label_hash(&h.env, "cap-canary-child");
    assert_eq!(
        client.try_delegate_capability(&canary_cap, &child_id, &worker, &XLM, &550u32, &canary_intent),
        Err(Ok(Error::CanaryDelegationForbidden))
    );

    // Previewing a canary reports CanaryTriggered without mutating state.
    let prev = client.preview_spend_with_capability(
        &agent,
        &decoy_merchant,
        &XLM,
        &canary_cap,
        &canary_intent,
    );
    assert!(!prev.approved);
    assert_eq!(prev.reason, DenyReason::CanaryTriggered);
    assert!(!client.get_circuit_breaker(&agent).quarantined);
    assert!(!client.get_canary_meta(&canary_cap).unwrap().triggered);

    // Prompt-injected agent steps on the canary decoy once -> 0 XLM moved + INSTANT quarantine!
    let trap = client.spend_with_capability(
        &agent,
        &decoy_merchant,
        &XLM,
        &canary_cap,
        &canary_intent,
    );
    let trap_events = h.env.events().all();
    assert!(!trap.approved);
    assert_eq!(trap.reason, DenyReason::CanaryTriggered);
    assert_eq!(h.balance(&decoy_merchant), 0);
    assert_eq!(h.balance(&h.contract_id), 50 * XLM);
    assert!(!client.is_nullifier_consumed(&canary_cap));

    let meta_after = client.get_canary_meta(&canary_cap).unwrap();
    assert!(meta_after.triggered);
    assert_eq!(meta_after.triggered_at, T0);
    assert_eq!(meta_after.triggered_ledger, 500);

    let cb = client.get_circuit_breaker(&agent);
    assert!(cb.quarantined);
    assert_eq!(cb.last_deny_reason, DenyReason::CanaryTriggered);

    let trap_expected = CanaryTrapTriggered {
        cap_id: canary_cap.clone(),
        agent: agent.clone(),
        merchant: decoy_merchant.clone(),
        amount: XLM,
        intent_hash: canary_intent.clone(),
        quarantined_at: T0,
        triggered_ledger: 500,
    }
    .to_xdr(&h.env, &h.contract_id);
    assert!(trap_events.events().contains(&trap_expected));

    // Even the agent's LEGITIMATE capability is now atomically frozen!
    let frozen = client.spend_with_capability(&agent, &merchant, &XLM, &real_cap, &real_intent);
    assert!(!frozen.approved);
    assert_eq!(frozen.reason, DenyReason::AgentQuarantined);
    assert_eq!(h.balance(&merchant), 0);

    // Owner clears quarantine -> legitimate capability works again.
    client.clear_quarantine(&agent);
    let ok = client.spend_with_capability(&agent, &merchant, &XLM, &real_cap, &real_intent);
    assert!(ok.approved);
    assert_eq!(h.balance(&merchant), XLM);
}

#[test]
fn audit_hash_chain_tracks_approvals_denials_and_detects_tampering() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let rogue = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(700);

    let zero = BytesN::from_array(&h.env, &[0u8; 32]);
    let init_chain = client.get_audit_chain();
    assert_eq!(init_chain.seq, 0);
    assert_eq!(init_chain.head, zero);

    // Step 1: Approved spend
    assert!(client.spend(&agent, &merchant, &(2 * XLM)).approved);
    let h1_expected = recompute_audit_head(
        &h.env,
        &zero,
        1,
        700,
        T0,
        AUDIT_KIND_SPEND_APPROVED,
        DenyReason::None,
        2 * XLM,
        &zero,
        &agent,
        &merchant,
    );
    let chain1 = client.get_audit_chain();
    assert_eq!(chain1.seq, 1);
    assert_eq!(chain1.head, h1_expected);

    // Step 2: Denied spend (still advances the on-chain hash chain!)
    h.env.ledger().set_sequence_number(701);
    let denied = client.spend(&agent, &rogue, &XLM);
    assert!(!denied.approved);
    assert_eq!(denied.reason, DenyReason::MerchantNotAllowed);
    let h2_expected = recompute_audit_head(
        &h.env,
        &h1_expected,
        2,
        701,
        T0,
        AUDIT_KIND_SPEND_DENIED,
        DenyReason::MerchantNotAllowed,
        XLM,
        &zero,
        &agent,
        &rogue,
    );
    let chain2 = client.get_audit_chain();
    assert_eq!(chain2.seq, 2);
    assert_eq!(chain2.head, h2_expected);

    // Step 3: Canary hit
    h.env.ledger().set_sequence_number(702);
    let canary_id = label_hash(&h.env, "cap-chain-canary");
    let canary_intent = label_hash(&h.env, "intent-chain-canary");
    client.register_canary_capability(
        &canary_id,
        &agent,
        &rogue,
        &h.token,
        &XLM,
        &800u32,
        &canary_intent,
    );
    let canary_res = client.spend_with_capability(&agent, &rogue, &XLM, &canary_id, &canary_intent);
    assert_eq!(canary_res.reason, DenyReason::CanaryTriggered);
    let h3_expected = recompute_audit_head(
        &h.env,
        &h2_expected,
        3,
        702,
        T0,
        AUDIT_KIND_CANARY_TRIGGERED,
        DenyReason::CanaryTriggered,
        XLM,
        &canary_id,
        &agent,
        &rogue,
    );
    let chain3 = client.get_audit_chain();
    assert_eq!(chain3.seq, 3);
    assert_eq!(chain3.head, h3_expected);

    // Tamper test: omitting step 2 (recomputing step 3 directly over step 1) MUST diverge!
    let tampered_omit = recompute_audit_head(
        &h.env,
        &h1_expected,
        2,
        702,
        T0,
        AUDIT_KIND_CANARY_TRIGGERED,
        DenyReason::CanaryTriggered,
        XLM,
        &canary_id,
        &agent,
        &rogue,
    );
    assert_ne!(tampered_omit, chain3.head);
}

#[test]
fn guardian_can_pause_and_quarantine_but_cannot_unpause_or_withdraw() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    let guardian = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    // Without guardian configured, guardian calls return GuardianNotAuthorized.
    assert_eq!(client.get_guardian(), None);
    assert_eq!(client.try_guardian_pause(), Err(Ok(Error::GuardianNotAuthorized)));
    assert_eq!(
        client.try_guardian_quarantine(&agent),
        Err(Ok(Error::GuardianNotAuthorized))
    );

    // Owner appoints guardian.
    client.set_guardian(&Some(guardian.clone()));
    assert_eq!(client.get_guardian(), Some(guardian.clone()));

    // Guardian can quarantine an agent and pause the vault.
    let cb = client.guardian_quarantine(&agent);
    assert!(cb.quarantined);
    assert_eq!(
        client.spend(&agent, &merchant, &XLM).reason,
        DenyReason::AgentQuarantined
    );

    client.guardian_pause();
    assert!(client.get_config().paused);
    assert_eq!(
        client.spend(&agent, &merchant, &XLM).reason,
        DenyReason::VaultPaused
    );

    // Separation of privilege check in non-mocked auth env: guardian CANNOT unpause or withdraw!
    let env2 = Env::default();
    env2.ledger().set_timestamp(T0);
    let owner2 = Address::generate(&env2);
    let guardian2 = Address::generate(&env2);
    let sac2 = env2.register_stellar_asset_contract_v2(owner2.clone());
    let token2 = sac2.address();
    let contract2 = env2.register(OrbitGuardPolicy, (owner2.clone(), token2));
    let client2 = OrbitGuardPolicyClient::new(&env2, &contract2);

    // Owner authorizes set_guardian
    client2
        .mock_auths(&[MockAuth {
            address: &owner2,
            invoke: &MockAuthInvoke {
                contract: &contract2,
                fn_name: "set_guardian",
                args: (Some(guardian2.clone()),).into_val(&env2),
                sub_invokes: &[],
            },
        }])
        .set_guardian(&Some(guardian2.clone()));

    // Guardian authorizes guardian_pause -> succeeds!
    client2
        .mock_auths(&[MockAuth {
            address: &guardian2,
            invoke: &MockAuthInvoke {
                contract: &contract2,
                fn_name: "guardian_pause",
                args: ().into_val(&env2),
                sub_invokes: &[],
            },
        }])
        .guardian_pause();
    assert!(client2.get_config().paused);

    // Guardian tries to unpause via set_paused(false) -> MUST FAIL (owner-only)!
    let bad_unpause = client2
        .mock_auths(&[MockAuth {
            address: &guardian2,
            invoke: &MockAuthInvoke {
                contract: &contract2,
                fn_name: "set_paused",
                args: (false,).into_val(&env2),
                sub_invokes: &[],
            },
        }])
        .try_set_paused(&false);
    assert!(bad_unpause.is_err());

    // Guardian tries to withdraw -> MUST FAIL (owner-only)!
    let bad_withdraw = client2
        .mock_auths(&[MockAuth {
            address: &guardian2,
            invoke: &MockAuthInvoke {
                contract: &contract2,
                fn_name: "withdraw",
                args: (guardian2.clone(), XLM).into_val(&env2),
                sub_invokes: &[],
            },
        }])
        .try_withdraw(&guardian2, &XLM);
    assert!(bad_withdraw.is_err());
}

#[test]
fn timelocked_upgrade_blocks_direct_upgrade_and_enforces_delay() {
    let h = Harness::new();
    let client = h.client();
    h.env.ledger().set_sequence_number(1_000);

    assert_eq!(client.get_upgrade_timelock(), 0);
    assert_eq!(client.get_pending_upgrade(), None);
    assert_eq!(client.try_cancel_upgrade(), Err(Ok(Error::NoPendingUpgrade)));
    assert_eq!(client.try_execute_upgrade(), Err(Ok(Error::NoPendingUpgrade)));

    // Excessively long delay is rejected.
    assert_eq!(
        client.try_configure_upgrade_timelock(&(MAX_UPGRADE_TIMELOCK_LEDGERS + 1)),
        Err(Ok(Error::InvalidTimelockDelay))
    );

    // Configure 100-ledger timelock (~8 minutes).
    assert_eq!(client.configure_upgrade_timelock(&100u32), 100u32);
    assert_eq!(client.get_upgrade_timelock(), 100u32);

    // Direct upgrade is now blocked!
    let fake_hash = label_hash(&h.env, "wasm-v8-candidate");
    assert_eq!(
        client.try_upgrade(&fake_hash),
        Err(Ok(Error::UpgradeTimelockActive))
    );

    // Schedule upgrade -> execute_after_ledger = 1100.
    let pending = client.schedule_upgrade(&fake_hash);
    assert_eq!(pending.wasm_hash, fake_hash);
    assert_eq!(pending.scheduled_at_ledger, 1_000);
    assert_eq!(pending.execute_after_ledger, 1_100);
    assert_eq!(client.get_pending_upgrade(), Some(pending));

    // Attempting to execute before ledger 1100 fails!
    h.env.ledger().set_sequence_number(1_099);
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(Error::UpgradeTimelockNotElapsed))
    );

    // Owner cancels scheduled upgrade.
    client.cancel_upgrade();
    assert_eq!(client.get_pending_upgrade(), None);
    assert_eq!(client.try_execute_upgrade(), Err(Ok(Error::NoPendingUpgrade)));
}

fn fuzz_hash(env: &Env, label: &str) -> BytesN<32> {
    env.crypto()
        .sha256(&Bytes::from_slice(env, label.as_bytes()))
        .to_bytes()
}

/// Deterministic SplitMix64 PRNG for reproducible CI invariant fuzzing (zero external crates).
struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

/// Executable 5-Invariant Randomized Adversarial State-Machine Fuzzer.
///
/// Runs 2,000 deterministic randomized transitions across 3 agents, 3 merchants,
/// root/delegated/canary capabilities, circuit breakers, guardian actions, deposits,
/// withdrawals, and ledger/time shifts. Full-tree checks for I2 and I3 run every
/// 50 transitions and at the final step. The five invariants are
/// - I1: Fund conservation (`vault_balance + total_spent == total_deposited - total_withdrawn`)
/// - I2: A2A budget conservation (root tree `spent + remaining <= initial_root_max_amount`)
/// - I3: Single-use nullifier permanence (consumed `cap_id` is never approved again)
/// - I4: Quarantine & canary monotonicity (quarantined agent never spends until owner clears)
/// - I5: Cryptographic audit hash-chain integrity (`audit_head` matches independent SHA-256)
#[test]
fn fuzz_five_security_invariants_across_2000_adversarial_transitions() {
    let h = Harness::new();
    let client = h.client();
    let guardian = Address::generate(&h.env);
    let agents = [
        Address::generate(&h.env),
        Address::generate(&h.env),
        Address::generate(&h.env),
    ];
    let merchants = [
        Address::generate(&h.env),
        Address::generate(&h.env),
        Address::generate(&h.env),
    ];
    let rogue_merchant = Address::generate(&h.env);

    // Seed initial vault balance and policies for all 3 agents.
    let initial_deposit = 500 * XLM;
    h.mint(&h.owner, initial_deposit);
    client.deposit(&initial_deposit);
    client.set_guardian(&Some(guardian.clone()));

    let mut now = T0;
    let mut ledger: u32 = 1_000;
    h.env.ledger().set_timestamp(now);
    h.env.ledger().set_sequence_number(ledger);

    for (idx, ag) in agents.iter().enumerate() {
        let mut allow = Vec::new(&h.env);
        allow.push_back(merchants[0].clone());
        allow.push_back(merchants[1].clone());
        if idx == 0 {
            allow.push_back(merchants[2].clone());
        }
        client.register_agent(
            ag,
            &Policy {
                active: true,
                per_tx_limit: 5 * XLM,
                daily_limit: 20 * XLM,
                allowed_merchants: allow,
                expires_at: 0,
            },
        );
        client.configure_circuit_breaker(ag, &3u32);
    }

    // Shadow model state for the 5 invariants.
    let mut rng = SplitMix64(0x50F0_FECE_0007_2026);
    let mut expected_deposited = initial_deposit;
    let mut expected_withdrawn: i128 = 0;
    let mut expected_spent: i128 = 0;

    struct TrackedCap {
        id: BytesN<32>,
        root_idx: usize,
        agent_idx: usize,
        merchant_idx: usize,
        intent: BytesN<32>,
        is_canary: bool,
        consumed: bool,
        paid_amount: i128,
    }
    struct RootBudget {
        initial_max: i128,
    }
    let mut roots: std::vec::Vec<RootBudget> = std::vec::Vec::new();
    let mut caps: std::vec::Vec<TrackedCap> = std::vec::Vec::new();
    let mut cap_counter: u64 = 0;

    let zero_cap = BytesN::from_array(&h.env, &[0u8; 32]);
    let mut shadow_seq: u64 = 0;
    let mut shadow_head = zero_cap.clone();

    const STEPS: usize = 2_000;
    for step in 0..STEPS {
        let op = rng.range(100);
        let ag_idx = rng.range(agents.len());
        let ag = &agents[ag_idx];
        let m_idx = rng.range(merchants.len() + 1);
        let merchant = if m_idx < merchants.len() {
            &merchants[m_idx]
        } else {
            &rogue_merchant
        };

        let was_quarantined = client.get_circuit_breaker(ag).quarantined;
        let bal_before = h.balance(&h.contract_id);

        if op < 22 {
            // Direct policy spend (valid or adversarial amount/merchant)
            let amount = ((rng.range(8) + 1) as i128) * XLM;
            let receipt = client.spend(ag, merchant, &amount);
            let now_quarantined = client.get_circuit_breaker(ag).quarantined;
            if receipt.approved {
                // I4: Quarantined agent must NEVER be approved!
                assert!(!was_quarantined, "step {step}: quarantined agent approved");
                expected_spent += amount;
                assert_eq!(h.balance(&h.contract_id), bal_before - amount);
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    AUDIT_KIND_SPEND_APPROVED,
                    DenyReason::None,
                    amount,
                    &zero_cap,
                    ag,
                    merchant,
                );
            } else {
                // I1: Denied spend moves 0 stroops!
                assert_eq!(h.balance(&h.contract_id), bal_before);
                let kind = if !was_quarantined && now_quarantined {
                    AUDIT_KIND_AUTO_QUARANTINED
                } else {
                    AUDIT_KIND_SPEND_DENIED
                };
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    kind,
                    receipt.reason,
                    amount,
                    &zero_cap,
                    ag,
                    merchant,
                );
            }
        } else if op < 36 && caps.len() < 80 {
            // Owner registers a new root capability (with delegation enabled)
            cap_counter += 1;
            let label = std::format!("fuzz-cap-{cap_counter}");
            let cap_id = fuzz_hash(&h.env, &label);
            let intent = fuzz_hash(&h.env, &std::format!("fuzz-intent-{cap_counter}"));
            let max_amt = ((rng.range(6) + 2) as i128) * XLM;
            let exp = ledger + 50 + (rng.range(200) as u32);
            let target_m = rng.range(merchants.len());
            client.register_capability(
                &cap_id,
                ag,
                &merchants[target_m],
                &h.token,
                &max_amt,
                &exp,
                &intent,
            );
            client.enable_delegation(&cap_id, &MAX_DELEGATION_DEPTH);
            let root_idx = roots.len();
            roots.push(RootBudget { initial_max: max_amt });
            caps.push(TrackedCap {
                id: cap_id,
                root_idx,
                agent_idx: ag_idx,
                merchant_idx: target_m,
                intent,
                is_canary: false,
                consumed: false,
                paid_amount: 0,
            });
        } else if op < 42 && caps.len() < 80 {
            // Owner plants a canary capability trap
            cap_counter += 1;
            let cap_id = fuzz_hash(&h.env, &std::format!("fuzz-canary-{cap_counter}"));
            let intent = fuzz_hash(&h.env, &std::format!("fuzz-canary-int-{cap_counter}"));
            let exp = ledger + 150;
            client.register_canary_capability(
                &cap_id,
                ag,
                &rogue_merchant,
                &h.token,
                &(2 * XLM),
                &exp,
                &intent,
            );
            let root_idx = roots.len();
            roots.push(RootBudget { initial_max: 2 * XLM });
            caps.push(TrackedCap {
                id: cap_id,
                root_idx,
                agent_idx: ag_idx,
                merchant_idx: merchants.len(), // rogue
                intent,
                is_canary: true,
                consumed: false,
                paid_amount: 0,
            });
        } else if op < 58 && !caps.is_empty() && caps.len() < 120 {
            // Attempt A2A sub-delegation (valid or adversarial budget inflation/self-delegation)
            let p_idx = rng.range(caps.len());
            let parent_id = caps[p_idx].id.clone();
            let root_idx = caps[p_idx].root_idx;
            let parent_m_idx = caps[p_idx].merchant_idx;
            let parent_m = if parent_m_idx < merchants.len() {
                merchants[parent_m_idx].clone()
            } else {
                rogue_merchant.clone()
            };
            cap_counter += 1;
            let child_id = fuzz_hash(&h.env, &std::format!("fuzz-child-{cap_counter}"));
            let child_intent = fuzz_hash(&h.env, &std::format!("fuzz-cint-{cap_counter}"));
            let sub_idx = rng.range(agents.len());
            let child_amt = ((rng.range(4) + 1) as i128) * XLM;
            let child_exp = ledger + 10 + (rng.range(100) as u32);
            if let Ok(Ok(_child)) = client.try_delegate_capability(
                &parent_id,
                &child_id,
                &agents[sub_idx],
                &child_amt,
                &child_exp,
                &child_intent,
            ) {
                assert!(!caps[p_idx].is_canary, "step {step}: canary was delegated!");
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    AUDIT_KIND_CAPABILITY_DELEGATED,
                    DenyReason::None,
                    child_amt,
                    &child_id,
                    &agents[sub_idx],
                    &parent_m,
                );
                caps.push(TrackedCap {
                    id: child_id,
                    root_idx,
                    agent_idx: sub_idx,
                    merchant_idx: parent_m_idx,
                    intent: child_intent,
                    is_canary: false,
                    consumed: false,
                    paid_amount: 0,
                });
            }
        } else if op < 80 && !caps.is_empty() {
            // Attempt capability spend (valid, replay, intent swap, wrong agent, or canary hit)
            let c_idx = rng.range(caps.len());
            let cap_id = caps[c_idx].id.clone();
            let use_correct_agent = rng.range(4) != 0;
            let caller_idx = if use_correct_agent {
                caps[c_idx].agent_idx
            } else {
                ag_idx
            };
            let caller = &agents[caller_idx];
            let caller_was_q = client.get_circuit_breaker(caller).quarantined;
            let target_m = if caps[c_idx].merchant_idx < merchants.len() {
                &merchants[caps[c_idx].merchant_idx]
            } else {
                &rogue_merchant
            };
            let used_intent = if rng.range(4) != 0 {
                caps[c_idx].intent.clone()
            } else {
                fuzz_hash(&h.env, "fuzz-wrong-intent")
            };
            let amount = ((rng.range(4) + 1) as i128) * XLM;

            let receipt =
                client.spend_with_capability(caller, target_m, &amount, &cap_id, &used_intent);
            let caller_now_q = client.get_circuit_breaker(caller).quarantined;
            if receipt.approved {
                // I3: Consumed capability must NEVER approve twice!
                assert!(!caps[c_idx].consumed, "step {step}: nullifier replayed!");
                // I4: Canary and quarantined agents must NEVER approve!
                assert!(!caps[c_idx].is_canary, "step {step}: canary paid out!");
                assert!(!caller_was_q, "step {step}: quarantined agent approved cap!");
                caps[c_idx].consumed = true;
                caps[c_idx].paid_amount = amount;
                expected_spent += amount;
                assert_eq!(h.balance(&h.contract_id), bal_before - amount);
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    AUDIT_KIND_SPEND_APPROVED,
                    DenyReason::None,
                    amount,
                    &cap_id,
                    caller,
                    target_m,
                );
            } else {
                assert_eq!(h.balance(&h.contract_id), bal_before);
                let kind = if receipt.reason == DenyReason::CanaryTriggered {
                    assert!(caller_now_q, "step {step}: canary did not quarantine agent!");
                    AUDIT_KIND_CANARY_TRIGGERED
                } else if !caller_was_q && caller_now_q {
                    AUDIT_KIND_AUTO_QUARANTINED
                } else {
                    AUDIT_KIND_SPEND_DENIED
                };
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    kind,
                    receipt.reason,
                    amount,
                    &cap_id,
                    caller,
                    target_m,
                );
            }
        } else if op < 86 && !caps.is_empty() {
            // Owner revokes a capability (testing cascading kill-switch safety)
            let c_idx = rng.range(caps.len());
            let _ = client.try_revoke_capability(&caps[c_idx].id);
        } else if op < 90 {
            // Owner clears quarantine
            client.clear_quarantine(ag);
            shadow_seq += 1;
            shadow_head = recompute_audit_head(
                &h.env,
                &shadow_head,
                shadow_seq,
                ledger,
                now,
                AUDIT_KIND_QUARANTINE_CLEARED,
                DenyReason::None,
                0,
                &zero_cap,
                ag,
                &h.owner,
            );
        } else if op < 93 {
            // Guardian pause / quarantine, then owner unpause
            if rng.range(2) == 0 {
                client.guardian_pause();
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    AUDIT_KIND_GUARDIAN_ACTION,
                    DenyReason::VaultPaused,
                    0,
                    &zero_cap,
                    &guardian,
                    &h.contract_id,
                );
                client.set_paused(&false);
            } else {
                client.guardian_quarantine(ag);
                shadow_seq += 1;
                shadow_head = recompute_audit_head(
                    &h.env,
                    &shadow_head,
                    shadow_seq,
                    ledger,
                    now,
                    AUDIT_KIND_GUARDIAN_ACTION,
                    DenyReason::AgentQuarantined,
                    0,
                    &zero_cap,
                    ag,
                    &guardian,
                );
            }
        } else if op < 96 {
            // Owner deposit or withdrawal
            if rng.range(2) == 0 {
                let dep = 5 * XLM;
                h.mint(&h.owner, dep);
                client.deposit(&dep);
                expected_deposited += dep;
            } else {
                let wd = 2 * XLM;
                if client.try_withdraw(&h.owner, &wd).is_ok() {
                    expected_withdrawn += wd;
                }
            }
        } else {
            // Advance ledger & optionally cross UTC day boundary
            ledger += 3;
            now += if rng.range(5) == 0 { DAY_SECONDS } else { 15 };
            h.env.ledger().set_sequence_number(ledger);
            h.env.ledger().set_timestamp(now);
        }

        // --- ASSERT ALL 5 INVARIANTS AT EVERY SINGLE STEP ---
        // I1: Fund conservation
        let stats = client.get_stats();
        assert_eq!(stats.total_deposited, expected_deposited, "step {step}: I1 deposited");
        assert_eq!(stats.total_withdrawn, expected_withdrawn, "step {step}: I1 withdrawn");
        assert_eq!(stats.total_spent, expected_spent, "step {step}: I1 spent");
        assert_eq!(
            h.balance(&h.contract_id) + stats.total_spent,
            stats.total_deposited - stats.total_withdrawn,
            "step {step}: I1 fund conservation violated"
        );

        // I5: Cryptographic audit hash-chain integrity
        let chain = client.get_audit_chain();
        assert_eq!(chain.seq, shadow_seq, "step {step}: I5 audit seq mismatch");
        assert_eq!(chain.head, shadow_head, "step {step}: I5 audit head mismatch");

        // I2 & I3 periodic full-tree check (every 50 steps + final step)
        if step % 50 == 49 || step == STEPS - 1 {
            let mut tree_totals = std::vec![0i128; roots.len()];
            for tc in &caps {
                if tc.consumed {
                    assert!(client.is_nullifier_consumed(&tc.id), "step {step}: I3 nullifier lost");
                    tree_totals[tc.root_idx] += tc.paid_amount;
                } else {
                    let stored = client.get_capability(&tc.id).unwrap();
                    tree_totals[tc.root_idx] += stored.max_amount;
                }
            }
            for (r_idx, root) in roots.iter().enumerate() {
                assert!(
                    tree_totals[r_idx] <= root.initial_max,
                    "step {step}: I2 A2A budget inflation on root {r_idx}: {} > {}",
                    tree_totals[r_idx],
                    root.initial_max
                );
            }
        }
    }

    // Confirm the fuzzer exercised substantial state transitions.
    assert!(shadow_seq >= 500, "fuzzer audit chain too short: {shadow_seq}");
    assert!(expected_spent > 0, "fuzzer never exercised approved spend");
}

// =========================================================================
// v8 tests: Merkle-Blind private allowlists & Tier-2 semantic co-signer
// =========================================================================

#[test]
fn canary_reports_only_owner_bound_decoy_in_public_and_merkle_modes() {
    use sorofence_immune_registry::{SoroFenceImmuneRegistry, SoroFenceImmuneRegistryClient};
    for merkle in [false, true] {
        for target_kind in 0..3 {
            let h = Harness::new();
            let client = h.client();
            let agent = Address::generate(&h.env);
            let merchant = Address::generate(&h.env);
            let decoy = Address::generate(&h.env);
            let other = Address::generate(&h.env);
            h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
            if merkle {
                let policy = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env]);
                client.update_policy(&agent, &policy);
                client.set_merchant_merkle_root(&agent, &Some(label_hash(&h.env, "root")));
            }
            let hub = h.env.register(SoroFenceImmuneRegistry, (h.owner.clone(), 1u32, 500u32));
            let registry = SoroFenceImmuneRegistryClient::new(&h.env, &hub);
            registry.set_vault_accredited(&h.contract_id, &true);
            client.set_immune_registry(&Some(hub.clone()));
            let cap = label_hash(&h.env, "canary");
            let intent = label_hash(&h.env, "intent");
            client.register_canary_capability(&cap, &agent, &decoy, &h.token, &XLM, &500u32, &intent);
            let target = match target_kind { 0 => &decoy, 1 => &merchant, _ => &other };
            let result = client.spend_with_capability(&agent, target, &XLM, &cap, &intent);
            assert_eq!(result.reason, DenyReason::CanaryTriggered);
            assert!(client.get_circuit_breaker(&agent).quarantined);
            assert_eq!(registry.is_blocked(target), target_kind == 0);
            assert_eq!(registry.get_stats().total_reports, if target_kind == 0 { 1 } else { 0 });
            assert_eq!(h.balance(&h.contract_id), 50 * XLM);
            assert_eq!(h.balance(target), 0);
        }
    }
}

fn test_merkle_leaf(env: &Env, merchant: &Address, salt: &BytesN<32>) -> BytesN<32> {
    let mut pre = Bytes::from_slice(env, b"SF_MERKLE_LEAF_V1");
    pre.append(&merchant.to_xdr(env));
    pre.append(&Bytes::from_slice(env, &salt.to_array()));
    env.crypto().sha256(&pre).to_bytes()
}

fn test_merkle_node(env: &Env, a: &BytesN<32>, b: &BytesN<32>) -> BytesN<32> {
    let a_arr = a.to_array();
    let b_arr = b.to_array();
    let mut pre = Bytes::from_slice(env, b"SF_MERKLE_NODE_V1");
    if a_arr <= b_arr {
        pre.append(&Bytes::from_slice(env, &a_arr));
        pre.append(&Bytes::from_slice(env, &b_arr));
    } else {
        pre.append(&Bytes::from_slice(env, &b_arr));
        pre.append(&Bytes::from_slice(env, &a_arr));
    }
    env.crypto().sha256(&pre).to_bytes()
}

#[test]
fn v8_merkle_blind_private_allowlist_and_tamper_resistance() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let m0 = Address::generate(&h.env);
    let m1 = Address::generate(&h.env);
    let m2 = Address::generate(&h.env);
    let m3 = Address::generate(&h.env);
    let rogue = Address::generate(&h.env);

    h.mint(&h.owner, 50 * XLM);
    client.deposit(&(50 * XLM));
    // Register agent with ZERO plaintext merchants exposed on-chain!
    client.register_agent(
        &agent,
        &Policy {
            active: true,
            per_tx_limit: 5 * XLM,
            daily_limit: 10 * XLM,
            allowed_merchants: Vec::new(&h.env),
            expires_at: 0,
        },
    );

    let s0 = label_hash(&h.env, "salt-m0");
    let s1 = label_hash(&h.env, "salt-m1");
    let s2 = label_hash(&h.env, "salt-m2");
    let s3 = label_hash(&h.env, "salt-m3");
    let l0 = test_merkle_leaf(&h.env, &m0, &s0);
    let l1 = test_merkle_leaf(&h.env, &m1, &s1);
    let l2 = test_merkle_leaf(&h.env, &m2, &s2);
    let l3 = test_merkle_leaf(&h.env, &m3, &s3);
    let n01 = test_merkle_node(&h.env, &l0, &l1);
    let n23 = test_merkle_node(&h.env, &l2, &l3);
    let root = test_merkle_node(&h.env, &n01, &n23);

    client.set_merchant_merkle_root(&agent, &Some(root.clone()));
    assert_eq!(client.get_merchant_merkle_root(&agent), Some(root.clone()));

    let proof_m2 = vec![&h.env, l3.clone(), n01.clone()];
    assert!(client.verify_merkle_proof(&root, &m2, &s2, &proof_m2));
    assert!(!client.verify_merkle_proof(&root, &rogue, &s2, &proof_m2));

    // Bare spend cannot supply the proof required by the configured Merkle root.
    let bare = client.spend(&agent, &m2, &(2 * XLM));
    assert!(!bare.approved);
    assert_eq!(bare.reason, DenyReason::MerkleProofInvalid);

    // Valid Merkle-Blind spend succeeds and transfers 2 XLM to m2!
    let intent = label_hash(&h.env, "intent-merkle-m2");
    let ok = client.spend_guarded(
        &agent,
        &m2,
        &(2 * XLM),
        &Some(s2.clone()),
        &proof_m2,
        &intent,
        &0u32,
        &None,
    );
    assert!(ok.approved);
    assert_eq!(h.balance(&m2), 2 * XLM);

    // Wrong salt -> non-silent MerkleProofInvalid (0 XLM moved, audit chain advances).
    let seq_before = client.get_audit_chain().seq;
    let bad_salt = client.spend_guarded(
        &agent,
        &m2,
        &XLM,
        &Some(s0.clone()),
        &proof_m2,
        &intent,
        &0u32,
        &None,
    );
    assert!(!bad_salt.approved);
    assert_eq!(bad_salt.reason, DenyReason::MerkleProofInvalid);
    assert_eq!(h.balance(&m2), 2 * XLM);
    assert_eq!(client.get_audit_chain().seq, seq_before + 1);

    // Rogue merchant with stolen proof -> MerkleProofInvalid.
    let bad_rogue = client.spend_guarded(
        &agent,
        &rogue,
        &XLM,
        &Some(s2.clone()),
        &proof_m2,
        &intent,
        &0u32,
        &None,
    );
    assert!(!bad_rogue.approved);
    assert_eq!(bad_rogue.reason, DenyReason::MerkleProofInvalid);
    assert_eq!(h.balance(&rogue), 0);

    // Clearing Merkle root restores plaintext allowlist behavior.
    client.set_merchant_merkle_root(&agent, &None);
    assert_eq!(client.get_merchant_merkle_root(&agent), None);
}

#[test]
fn v8_tier2_cosigner_fast_lane_enforcement_and_expiry() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
    h.env.ledger().set_sequence_number(900);

    let cosigner_pk = BytesN::from_array(&h.env, &[0x42u8; 32]);
    let cfg = client.configure_cosigner(&agent, &cosigner_pk, &XLM, &true);
    assert_eq!(cfg.fast_lane_limit, XLM);
    assert!(cfg.enabled);
    assert_eq!(client.get_cosigner(&agent), Some(cfg));

    // Tier 1 (<= 1 XLM fast lane): executes autonomously with zero co-signer friction!
    let fast_ok = client.spend(&agent, &merchant, &XLM);
    assert!(fast_ok.approved);
    assert_eq!(h.balance(&merchant), XLM);

    // Tier 2 (> 1 XLM): bare spend is blocked with CosignerRequired (no bypass!).
    let bare_blocked = client.spend(&agent, &merchant, &(3 * XLM));
    assert!(!bare_blocked.approved);
    assert_eq!(bare_blocked.reason, DenyReason::CosignerRequired);
    assert_eq!(h.balance(&merchant), XLM);

    // Tier 2 via spend_guarded without signature -> CosignerRequired.
    let intent = label_hash(&h.env, "intent-tier2-3xlm");
    let no_sig = client.spend_guarded(
        &agent,
        &merchant,
        &(3 * XLM),
        &None,
        &Vec::new(&h.env),
        &intent,
        &950u32,
        &None,
    );
    assert!(!no_sig.approved);
    assert_eq!(no_sig.reason, DenyReason::CosignerRequired);

    // Tier 2 with expired co-sign ledger (899 < 900) -> CosignerExpired.
    let dummy_sig = BytesN::from_array(&h.env, &[0x11u8; 64]);
    let expired = client.spend_guarded(
        &agent,
        &merchant,
        &(3 * XLM),
        &None,
        &Vec::new(&h.env),
        &intent,
        &899u32,
        &Some(dummy_sig),
    );
    assert!(!expired.approved);
    assert_eq!(expired.reason, DenyReason::CosignerExpired);
    assert_eq!(h.balance(&merchant), XLM);

    // Digest helper binds amount, merchant, intent, and expiry deterministically.
    let d1 = client.compute_cosign_digest(&agent, &merchant, &(3 * XLM), &intent, &950u32);
    let d2 = client.compute_cosign_digest(&agent, &merchant, &(3 * XLM), &intent, &950u32);
    let d3 = client.compute_cosign_digest(&agent, &merchant, &(4 * XLM), &intent, &950u32);
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
}

#[test]
fn f4_spend_and_capability_spend_extend_policy_and_capability_ttls() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    // Advance ledger enough that existing Policy TTL drops below BUMP_THRESHOLD.
    let cur_seq = h.env.ledger().sequence();
    let advance = BUMP_TO - BUMP_THRESHOLD + 5;
    h.env.ledger().set_sequence_number(cur_seq + advance);

    let ttl_before = h.env.as_contract(&h.contract_id, || {
        h.env
            .storage()
            .persistent()
            .get_ttl(&DataKey::Policy(agent.clone()))
    });
    assert!(ttl_before < BUMP_THRESHOLD);

    // Regular spend must bump Policy TTL back to BUMP_TO.
    let r = client.spend(&agent, &merchant, &XLM);
    assert!(r.approved);
    let ttl_after = h.env.as_contract(&h.contract_id, || {
        h.env
            .storage()
            .persistent()
            .get_ttl(&DataKey::Policy(agent.clone()))
    });
    assert_eq!(ttl_after, BUMP_TO);

    // Register a capability, let TTL decay below BUMP_THRESHOLD, and spend_with_capability.
    let cap_id = label_hash(&h.env, "cap-f4-ttl");
    let intent = label_hash(&h.env, "intent-f4-ttl");
    let now_seq = h.env.ledger().sequence();
    client.register_capability(
        &cap_id,
        &agent,
        &merchant,
        &h.token,
        &(2 * XLM),
        &(now_seq + advance + DAY_IN_LEDGERS + 50),
        &intent,
    );
    h.env.ledger().set_sequence_number(now_seq + advance);
    let cap_r = client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent);
    assert!(cap_r.approved);

    let (policy_ttl2, cap_ttl2) = h.env.as_contract(&h.contract_id, || {
        (
            h.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::Policy(agent.clone())),
            h.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::Capability(cap_id.clone())),
        )
    });
    assert_eq!(policy_ttl2, BUMP_TO);
    assert_eq!(cap_ttl2, BUMP_TO);
}

#[test]
fn f12_register_capability_rejects_already_consumed_nullifier() {
    let h = Harness::new();
    let client = h.client();
    let agent = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);

    let cap_id = label_hash(&h.env, "cap-f12-nullifier");
    let intent = label_hash(&h.env, "intent-f12-nullifier");
    let expiry = h.env.ledger().sequence() + 500;
    client.register_capability(&cap_id, &agent, &merchant, &h.token, &XLM, &expiry, &intent);
    let spent = client.spend_with_capability(&agent, &merchant, &XLM, &cap_id, &intent);
    assert!(spent.approved);

    // Even if the Capability entry were somehow absent, Nullifier(cap_id) still blocks re-registration.
    h.env.as_contract(&h.contract_id, || {
        h.env
            .storage()
            .persistent()
            .remove(&DataKey::Capability(cap_id.clone()));
    });
    let err = client
        .try_register_capability(&cap_id, &agent, &merchant, &h.token, &XLM, &expiry, &intent)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, Error::CapabilityAlreadyExists);
}

#[test]
fn audit_security_fixes_delegation_timelock_merkle_and_canary() {
    let h = Harness::new();
    let client = h.client();
    let agent_a = Address::generate(&h.env);
    let agent_b = Address::generate(&h.env);
    let merchant = Address::generate(&h.env);
    h.funded_vault_with_agent(&agent_a, &merchant, 50 * XLM);
    let pol_b = h.simple_policy(5 * XLM, 10 * XLM, vec![&h.env, merchant.clone()]);
    client.register_agent(&agent_b, &pol_b);

    // HIGH-5: Revoked parent agent cannot delegate its capability to another agent.
    let root_cap = label_hash(&h.env, "cap-audit-revoked-parent");
    let child_cap = label_hash(&h.env, "cap-audit-child");
    let intent = label_hash(&h.env, "intent-audit");
    let expiry = h.env.ledger().sequence() + 500;
    client.register_capability(&root_cap, &agent_a, &merchant, &h.token, &(5 * XLM), &expiry, &intent);
    client.enable_delegation(&root_cap, &2u32);
    client.revoke_agent(&agent_a);
    assert_eq!(
        client.try_delegate_capability(&root_cap, &child_cap, &agent_b, &(2 * XLM), &(expiry - 10), &intent),
        Err(Ok(Error::DelegationNotAllowed))
    );

    // HIGH-6: Active upgrade timelock cannot be bypassed by decreasing delay_ledgers to 0.
    assert_eq!(client.configure_upgrade_timelock(&100u32), 100u32);
    assert_eq!(
        client.try_configure_upgrade_timelock(&0u32),
        Err(Ok(Error::UpgradeTimelockActive))
    );
    assert_eq!(client.configure_upgrade_timelock(&200u32), 200u32);

    // MED-2 & MED-5: Bare spend() and preview_spend() cannot bypass MerchantMerkleRoot.
    let root = label_hash(&h.env, "merkle-root-audit");
    client.set_merchant_merkle_root(&agent_b, &Some(root));
    let preview_blocked = client.preview_spend(&agent_b, &merchant, &XLM);
    assert!(!preview_blocked.approved);
    assert_eq!(preview_blocked.reason, DenyReason::MerkleProofInvalid);
    let spend_blocked = client.spend(&agent_b, &merchant, &XLM);
    assert!(!spend_blocked.approved);
    assert_eq!(spend_blocked.reason, DenyReason::MerkleProofInvalid);
}


#[test]
fn delegation_revalidates_lineage_and_rejects_ineligible_recipients_without_debit() {
    for mode in 0..3 {
        let h = Harness::new(); let client = h.client();
        let a = Address::generate(&h.env); let b = Address::generate(&h.env);
        let merchant = Address::generate(&h.env); let missing = Address::generate(&h.env);
        let policy = h.funded_vault_with_agent(&a, &merchant, 50 * XLM);
        client.register_agent(&b, &policy);
        let root = label_hash(&h.env, "lineage-root"); let child = label_hash(&h.env, "lineage-child");
        let grand = label_hash(&h.env, "lineage-grand"); let intent = label_hash(&h.env, "lineage-intent");
        client.register_capability(&root, &a, &merchant, &h.token, &(5 * XLM), &500, &intent);
        client.enable_delegation(&root, &3);
        assert_eq!(client.try_delegate_capability(&root, &child, &missing, &(2 * XLM), &400, &intent), Err(Ok(Error::DelegationNotAllowed)));
        assert_eq!(client.get_capability(&root).unwrap().max_amount, 5 * XLM);
        client.delegate_capability(&root, &child, &b, &(2 * XLM), &400, &intent);
        assert_eq!(client.try_delegate_capability(&child, &grand, &a, &XLM, &300, &intent), Err(Ok(Error::SelfDelegationNotAllowed)));
        assert_eq!(client.get_capability(&child).unwrap().max_amount, 2 * XLM);
        if mode == 0 { client.revoke_agent(&a); }
        else if mode == 1 {
            let mut expired = policy.clone();
            // Existing policy can expire after it was granted.
            expired.expires_at = T0 + 1;
            client.update_policy(&a, &expired); h.env.ledger().set_timestamp(T0 + 2);
        } else {
            client.configure_circuit_breaker(&a, &1);
            client.spend(&a, &missing, &XLM);
        }
        let preview = client.preview_spend_with_capability(&b, &merchant, &XLM, &child, &intent);
        assert_eq!(preview.reason, DenyReason::CapabilityParentRevoked);
        assert_eq!(client.spend_with_capability(&b, &merchant, &XLM, &child, &intent).reason, preview.reason);
        assert_eq!(h.balance(&merchant), 0);
        assert_eq!(client.try_delegate_capability(&root, &grand, &b, &XLM, &300, &intent), Err(Ok(Error::DelegationNotAllowed)));
    }
}

#[test]
fn merkle_roots_require_proofs_even_with_empty_plaintext_list_and_capabilities() {
    for empty in [false, true] {
        let h = Harness::new(); let client = h.client();
        let agent = Address::generate(&h.env); let merchant = Address::generate(&h.env);
        let mut policy = h.funded_vault_with_agent(&agent, &merchant, 50 * XLM);
        let cap = label_hash(&h.env, "merkle-cap"); let intent = label_hash(&h.env, "merkle-intent");
        client.register_capability(&cap, &agent, &merchant, &h.token, &XLM, &500, &intent);
        if empty { policy.allowed_merchants = vec![&h.env]; client.update_policy(&agent, &policy); }
        client.set_merchant_merkle_root(&agent, &Some(label_hash(&h.env, "root")));
        assert_eq!(client.preview_spend(&agent, &merchant, &XLM).reason, DenyReason::MerkleProofInvalid);
        assert_eq!(client.spend(&agent, &merchant, &XLM).reason, DenyReason::MerkleProofInvalid);
        assert_eq!(client.preview_spend_with_capability(&agent, &merchant, &XLM, &cap, &intent).reason, DenyReason::MerkleProofInvalid);
        assert_eq!(client.spend_with_capability(&agent, &merchant, &XLM, &cap, &intent).reason, DenyReason::MerkleProofInvalid);
        assert_eq!(h.balance(&merchant), 0);
    }
}

#[test]
fn grant_rent_boundary_does_not_change_validity_or_replay_rules() {
    for span in [DAY_IN_LEDGERS, DAY_IN_LEDGERS + 1] {
        let h = Harness::new();
        let agent = Address::generate(&h.env);
        let payee = Address::generate(&h.env);
        h.funded_vault_with_agent(&agent, &payee, 50 * XLM);
        let cap = label_hash(&h.env, "ttl-edge");
        let intent = label_hash(&h.env, "purchase");
        let expiry = h.env.ledger().sequence() + span;
        let client = h.client();
        client.register_capability(&cap, &agent, &payee, &h.token, &XLM, &expiry, &intent);
        let ttl = h.env.as_contract(&h.contract_id, || {
            h.env.storage().persistent().get_ttl(&DataKey::Capability(cap.clone()))
        });
        assert_eq!(ttl, if span == DAY_IN_LEDGERS { DAY_IN_LEDGERS } else { BUMP_TO });
        h.env.ledger().set_sequence_number(expiry);
        let accepted = client.spend_with_capability(&agent, &payee, &XLM, &cap, &intent);
        assert!(accepted.approved);
        let retry = client.spend_with_capability(&agent, &payee, &XLM, &cap, &intent);
        assert_eq!(retry.reason, DenyReason::CapabilityReplayed);
        assert_eq!(h.balance(&payee), XLM);
    }
}
