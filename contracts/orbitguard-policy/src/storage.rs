use super::*;

// -------------------------------------------------------------------------
// Internal helpers
// -------------------------------------------------------------------------

pub(super) fn bump_instance(env: &Env) {
    env.storage().instance().extend_ttl(BUMP_THRESHOLD, BUMP_TO);
}

pub(super) fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, BUMP_THRESHOLD, BUMP_TO);
}

// A short-lived purchase needs both records online through inclusive expiry.
// They remain persistent after archival. Restoration preserves the original
// grant and its consumption marker, including the ban on reusing an ID.
pub(super) fn bump_grant(env: &Env, key: &DataKey, expiry_ledger: u32) {
    if expiry_ledger.saturating_sub(env.ledger().sequence()) <= DAY_IN_LEDGERS {
        env.storage()
            .persistent()
            .extend_ttl(key, DAY_IN_LEDGERS, DAY_IN_LEDGERS);
    } else {
        bump_persistent(env, key);
    }
}

// Spend is bucketed by UTC timestamp. TTL only controls hot storage, never
// the budget reset. Keep an extra day of headroom for variable close times.
pub(super) fn bump_daily_spend(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, DAY_IN_LEDGERS, 2 * DAY_IN_LEDGERS);
}

pub(super) fn load_owner(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Owner)
        .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized))
}

pub(super) fn load_token(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Token)
        .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized))
}

pub(super) fn load_paused(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Paused)
        .unwrap_or(false)
}

pub(super) fn read_stats(env: &Env) -> Stats {
    env.storage()
        .instance()
        .get(&DataKey::Stats)
        .unwrap_or(Stats {
            approved_count: 0,
            denied_count: 0,
            total_spent: 0,
            total_deposited: 0,
            total_withdrawn: 0,
        })
}

pub(super) fn token_client(env: &Env) -> TokenClient<'_> {
    TokenClient::new(env, &load_token(env))
}

/// Authorize the vault owner loaded from storage (never a caller-supplied address).
pub(super) fn require_owner(env: &Env) -> Address {
    let owner = load_owner(env);
    owner.require_auth();
    owner
}

/// Authorize the configured emergency guardian loaded from storage.
pub(super) fn require_guardian(env: &Env) -> Result<Address, Error> {
    let guardian: Address = env
        .storage()
        .instance()
        .get(&DataKey::Guardian)
        .ok_or(Error::GuardianNotAuthorized)?;
    guardian.require_auth();
    Ok(guardian)
}

pub(super) fn load_upgrade_timelock(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::UpgradeTimelockDelay)
        .unwrap_or(0)
}

pub(super) fn is_canary_cap(env: &Env, cap_id: &BytesN<32>) -> bool {
    env.storage()
        .persistent()
        .has(&DataKey::Canary(cap_id.clone()))
}
