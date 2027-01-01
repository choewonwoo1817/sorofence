#![no_std]
//! # SoroFence Immune Registry (`SoroFenceImmuneRegistry` — v10)
//!
//! Accredited vaults report a target. Each reporter contributes at most one
//! vote per target and round. A distinct vote refreshes the expiry and can
//! activate a block once the configured quorum is reached.
//!
//! A subscribing contract reads the registry during its own invocation.
//! The registry does not broadcast to vaults or guarantee a delivery time.
//! Governance uses `set_vault_accredited`, `configure` and `clear_threat`.
//! Clearance and expiry allow the same reporters to vote in a new round.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    panic_with_error, xdr::ToXdr, Address, Bytes, BytesN, Env,
};

contractmeta!(key = "binver", val = "1.0.0");
contractmeta!(
    key = "description",
    val = "SoroFence registry for quorum-based merchant reports, time-limited blocks and owner clearance on Soroban"
);

const DAY_IN_LEDGERS: u32 = 17_280;
const BUMP_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;
const BUMP_TO: u32 = 120 * DAY_IN_LEDGERS;
pub const DEFAULT_THREAT_TTL_LEDGERS: u32 = 7 * DAY_IN_LEDGERS; // ~7 days

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Owner,
    Quorum,
    DefaultTtlLedgers,
    Stats,
    AccreditedVault(Address),
    Threat(Address),
    VaultVote(Address, Address),
    ThreatEpoch(Address),
    ThreatTarget(BytesN<32>),
    HashIndexVersion,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreatRecord {
    pub target: Address,
    pub target_hash: BytesN<32>,
    pub reports: u32,
    pub blocked: bool,
    pub severity: u32,
    pub reason_code: u32,
    pub first_ledger: u32,
    pub last_ledger: u32,
    pub expires_at_ledger: u32,
    pub last_evidence_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImmuneStats {
    pub accredited_vaults: u32,
    pub total_reports: u64,
    /// Stored blocks. Expiry and quorum changes are reconciled on the next report or clearance
    /// for that target. Use is_blocked for a current payment decision.
    pub active_blocks: u64,
    pub cleared_threats: u64,
    pub attacks_prevented: u64,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
    VaultNotAccredited = 2,
    InvalidQuorum = 3,
    InvalidTtl = 4,
    ThreatNotFound = 5,
    ThreatNotBlocked = 6,
}

#[contractevent]
pub struct VaultAccredited {
    #[topic]
    pub vault: Address,
    pub accredited: bool,
}

#[contractevent]
pub struct ThreatReported {
    #[topic]
    pub target: Address,
    #[topic]
    pub reporter_vault: Address,
    pub reports: u32,
    pub quorum: u32,
    pub blocked: bool,
    pub severity: u32,
    pub reason_code: u32,
    pub evidence_hash: BytesN<32>,
}

#[contractevent]
pub struct CollectiveImmunityActivated {
    #[topic]
    pub target: Address,
    pub target_hash: BytesN<32>,
    pub reports: u32,
    pub expires_at_ledger: u32,
}

#[contractevent]
pub struct ThreatCleared {
    #[topic]
    pub target: Address,
    pub cleared_at_ledger: u32,
}

#[contractevent]
pub struct AttackPreventedByImmunity {
    #[topic]
    pub caller_vault: Address,
    #[topic]
    pub target: Address,
    pub ledger: u32,
}

#[contract]
pub struct SoroFenceImmuneRegistry;

#[contractimpl]
impl SoroFenceImmuneRegistry {
    /// Initialize registry with `owner`, confirmation `quorum` (`>= 1`), and default
    /// threat lifetime in ledgers. Zero selects quorum one or the default lifetime.
    /// A custom lifetime must fit the same range accepted by configure.
    pub fn __constructor(env: Env, owner: Address, quorum: u32, ttl_ledgers: u32) {
        if ttl_ledgers > BUMP_TO {
            panic_with_error!(&env, Error::InvalidTtl);
        }
        let q = quorum.max(1);
        let ttl = if ttl_ledgers == 0 {
            DEFAULT_THREAT_TTL_LEDGERS
        } else {
            ttl_ledgers
        };
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage().instance().set(&DataKey::Quorum, &q);
        env.storage().instance().set(&DataKey::HashIndexVersion, &2u32);
        env.storage()
            .instance()
            .set(&DataKey::DefaultTtlLedgers, &ttl);
        env.storage().instance().set(
            &DataKey::Stats,
            &ImmuneStats {
                accredited_vaults: 0,
                total_reports: 0,
                active_blocks: 0,
                cleared_threats: 0,
                attacks_prevented: 0,
            },
        );
        bump_instance(&env);
    }

    /// Accredit or revoke a SoroFence Sentinel Vault allowed to report on-chain threats.
    /// Owner only.
    pub fn set_vault_accredited(env: Env, vault: Address, accredited: bool) {
        let owner = load_owner(&env);
        owner.require_auth();

        let key = DataKey::AccreditedVault(vault.clone());
        let was_accredited: bool = env.storage().persistent().get(&key).unwrap_or(false);
        env.storage().persistent().set(&key, &accredited);
        bump_persistent(&env, &key);

        let mut stats = load_stats(&env);
        if accredited && !was_accredited {
            stats.accredited_vaults = stats.accredited_vaults.saturating_add(1);
        } else if !accredited && was_accredited {
            stats.accredited_vaults = stats.accredited_vaults.saturating_sub(1);
        }
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        VaultAccredited { vault, accredited }.publish(&env);
    }

    /// Update confirmation quorum (`>= 1`) and default TTL ledgers (`>= 1`). Owner only.
    pub fn configure(env: Env, quorum: u32, ttl_ledgers: u32) -> Result<(), Error> {
        let owner = load_owner(&env);
        owner.require_auth();
        if quorum == 0 {
            return Err(Error::InvalidQuorum);
        }
        if ttl_ledgers == 0 || ttl_ledgers > BUMP_TO {
            return Err(Error::InvalidTtl);
        }
        env.storage().instance().set(&DataKey::Quorum, &quorum);
        env.storage()
            .instance()
            .set(&DataKey::DefaultTtlLedgers, &ttl_ledgers);
        bump_instance(&env);
        Ok(())
    }

    /// Report a verified threat target (e.g., attacker merchant that tripped an on-chain
    /// Canary Trap). Caller MUST be an accredited Sentinel Vault (`reporter_vault.require_auth()`).
    ///
    /// Deduplicates reports per `(target, reporter_vault)` and activates collective immunity
    /// once `reports >= quorum`.
    pub fn report_threat(
        env: Env,
        reporter_vault: Address,
        target: Address,
        severity: u32,
        reason_code: u32,
        evidence_hash: BytesN<32>,
    ) -> Result<ThreatRecord, Error> {
        reporter_vault.require_auth();

        let acc_key = DataKey::AccreditedVault(reporter_vault.clone());
        let is_accredited: bool = env.storage().persistent().get(&acc_key).unwrap_or(false);
        if !is_accredited {
            return Err(Error::VaultNotAccredited);
        }
        bump_persistent(&env, &acc_key);

        let ledger = env.ledger().sequence();
        let quorum = load_quorum(&env);
        let ttl = load_ttl(&env);
        let expires_at = ledger.saturating_add(ttl);
        let target_hash = compute_target_hash(&env, &target);

        let threat_key = DataKey::Threat(target.clone());
        let epoch_key = DataKey::ThreatEpoch(target.clone());
        let mut epoch: u64 = env.storage().persistent().get(&epoch_key).unwrap_or(1);
        let existing = env
            .storage()
            .persistent()
            .get::<DataKey, ThreatRecord>(&threat_key);
        let previous_block = existing.as_ref().is_some_and(|r| r.blocked);
        let mut rec = match existing {
            Some(current) if current.reports > 0 && ledger <= current.expires_at_ledger => current,
            previous => {
                // clear_threat already advanced the epoch for a cleared record.
                // Only a naturally expired round still needs to be advanced.
                if previous.is_some_and(|r| r.reports > 0) {
                    epoch = epoch.saturating_add(1);
                }
                ThreatRecord {
                    target: target.clone(),
                    target_hash: target_hash.clone(),
                    reports: 0,
                    blocked: false,
                    severity,
                    reason_code,
                    first_ledger: ledger,
                    last_ledger: ledger,
                    expires_at_ledger: expires_at,
                    last_evidence_hash: evidence_hash.clone(),
                }
            }
        };

        let vote_key = DataKey::VaultVote(target.clone(), reporter_vault.clone());
        let voted_epoch: u64 = env.storage().persistent().get(&vote_key).unwrap_or(0);
        if voted_epoch == epoch && rec.reports > 0 {
            // Duplicate vote within the same epoch: no-op so a single vault cannot
            // inflate counts, extend TTL indefinitely, or overwrite forensic metadata.
            if !env.storage().persistent().has(&DataKey::ThreatTarget(target_hash)) {
                index_target(&env, &target);
            }
            rec.blocked = rec.reports >= quorum && ledger <= rec.expires_at_ledger;
            return Ok(rec);
        }

        // A round cannot outlive its earliest stored vote. Otherwise that vote
        // could expire while later reporters keep the round active, allowing a
        // archived vote inconsistent with a still-active round. Fresh rounds
        // advance the epoch above.
        let expires_at = expires_at.min(rec.first_ledger.saturating_add(BUMP_TO));
        let was_blocked = rec.blocked;
        rec.reports = rec.reports.saturating_add(1);
        // Keep the round identifier alive whenever an accepted vote refreshes
        // its threat. Otherwise an active round could outlive its epoch.
        env.storage().persistent().set(&epoch_key, &epoch);
        env.storage().persistent().extend_ttl(&epoch_key, BUMP_TO, BUMP_TO);
        env.storage().persistent().set(&vote_key, &epoch);
        // Reused keys from a cleared round may otherwise retain a shorter TTL.
        env.storage().persistent().extend_ttl(&vote_key, BUMP_TO, BUMP_TO);

        rec.last_ledger = ledger;
        rec.expires_at_ledger = expires_at;
        if severity > rec.severity {
            rec.severity = severity;
        }
        rec.reason_code = reason_code;
        rec.last_evidence_hash = evidence_hash.clone();
        rec.blocked = rec.reports >= quorum;

        env.storage().persistent().set(&threat_key, &rec);
        env.storage().persistent().extend_ttl(&threat_key, BUMP_TO, BUMP_TO);

        let target_key = DataKey::ThreatTarget(target_hash.clone());
        env.storage().persistent().set(&target_key, &target);
        env.storage().persistent().extend_ttl(&target_key, BUMP_TO, BUMP_TO);
        let mut stats = load_stats(&env);
        stats.total_reports = stats.total_reports.saturating_add(1);
        if previous_block && !rec.blocked {
            stats.active_blocks = stats.active_blocks.saturating_sub(1);
        } else if rec.blocked && !previous_block {
            stats.active_blocks = stats.active_blocks.saturating_add(1);
        }
        if rec.blocked && !was_blocked {
            CollectiveImmunityActivated {
                target: target.clone(),
                target_hash,
                reports: rec.reports,
                expires_at_ledger: expires_at,
            }
            .publish(&env);
        }
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        ThreatReported {
            target,
            reporter_vault,
            reports: rec.reports,
            quorum,
            blocked: rec.blocked,
            severity: rec.severity,
            reason_code,
            evidence_hash,
        }
        .publish(&env);

        Ok(rec)
    }

    /// Compact cross-contract entrypoint invoked atomically by an accredited
    /// `OrbitGuardPolicy` vault when an on-chain Canary Trap triggers.
    /// Returns `true` when collective immunity is active for `target`.
    pub fn report_canary_signal(
        env: Env,
        reporter_vault: Address,
        target: Address,
        severity: u32,
        reason_code: u32,
        evidence_hash: BytesN<32>,
    ) -> Result<bool, Error> {
        let rec = Self::report_threat(
            env,
            reporter_vault,
            target,
            severity,
            reason_code,
            evidence_hash,
        )?;
        Ok(rec.blocked)
    }

    /// End a pending or blocked round. Repeated clearance is a no-op. Owner only.
    pub fn clear_threat(env: Env, target: Address) -> Result<(), Error> {
        let owner = load_owner(&env);
        owner.require_auth();

        let threat_key = DataKey::Threat(target.clone());
        let mut rec: ThreatRecord = env
            .storage()
            .persistent()
            .get(&threat_key)
            .ok_or(Error::ThreatNotFound)?;

        let was_blocked = rec.blocked;
        if !was_blocked && rec.reports == 0 {
            return Ok(());
        }
        rec.blocked = false;
        rec.reports = 0;
        rec.expires_at_ledger = 0;
        env.storage().persistent().set(&threat_key, &rec);
        bump_persistent(&env, &threat_key);

        // Advance per-target epoch so accredited vaults can vote again in future rounds.
        let epoch_key = DataKey::ThreatEpoch(target.clone());
        let epoch = env.storage().persistent().get(&epoch_key).unwrap_or(1);
        advance_epoch(&env, &epoch_key, epoch);

        index_target(&env, &target);

        let mut stats = load_stats(&env);
        if was_blocked {
            stats.active_blocks = stats.active_blocks.saturating_sub(1);
        }
        stats.cleared_threats = stats.cleared_threats.saturating_add(1);
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);

        ThreatCleared {
            target,
            cleared_at_ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(())
    }

    /// Optional telemetry call invoked by a protected vault when collective immunity
    /// prevented an attack. Accredited vault only.
    pub fn record_prevented(env: Env, caller_vault: Address, target: Address) -> Result<(), Error> {
        caller_vault.require_auth();
        let acc_key = DataKey::AccreditedVault(caller_vault.clone());
        let is_accredited: bool = env.storage().persistent().get(&acc_key).unwrap_or(false);
        if !is_accredited {
            return Err(Error::VaultNotAccredited);
        }
        if !Self::is_blocked(env.clone(), target.clone()) {
            return Err(Error::ThreatNotBlocked);
        }
        bump_persistent(&env, &acc_key);
        let mut stats = load_stats(&env);
        stats.attacks_prevented = stats.attacks_prevented.saturating_add(1);
        env.storage().instance().set(&DataKey::Stats, &stats);
        bump_instance(&env);
        AttackPreventedByImmunity {
            caller_vault,
            target,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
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

    // ---------------------------------------------------------------------
    // O(1) Cross-Contract Read Views (called by Policy, ZK Budget, SmartAccount)
    // ---------------------------------------------------------------------

    /// Returns `true` iff `target` is actively blocked by collective immunity and has not expired.
    pub fn is_blocked(env: Env, target: Address) -> bool {
        let ledger = env.ledger().sequence();
        match env
            .storage()
            .persistent()
            .get::<DataKey, ThreatRecord>(&DataKey::Threat(target))
        {
            Some(rec) => rec.reports >= load_quorum(&env) && ledger <= rec.expires_at_ledger,
            None => false,
        }
    }

    /// Deterministic O(1) lookup by `SHA-256(b"SF_THREAT_V1" || target.to_xdr)`.
    pub fn is_hash_blocked(env: Env, target_hash: BytesN<32>) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, Address>(&DataKey::ThreatTarget(target_hash))
        {
            Some(target) => Self::is_blocked(env, target),
            // An upgraded legacy instance has no complete hash index. Never
            // silently allow an unknown hash until the owner indexes its target.
            None => env.storage().instance().get::<_, u32>(&DataKey::HashIndexVersion) != Some(2),
        }
    }

    /// Owner bootstrap for legacy upgrades. Hash keys are derived, never supplied
    /// by the caller. Fresh deployments populate their index on every report.
    pub fn index_legacy_target(env: Env, target: Address) {
        load_owner(&env).require_auth();
        index_target(&env, &target);
        bump_instance(&env);
    }

    /// Last stored record, including expired records. Use is_blocked for live status.
    pub fn get_threat(env: Env, target: Address) -> Option<ThreatRecord> {
        env.storage().persistent().get(&DataKey::Threat(target))
    }

    pub fn is_vault_accredited(env: Env, vault: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::AccreditedVault(vault))
            .unwrap_or(false)
    }

    pub fn get_quorum(env: Env) -> u32 {
        load_quorum(&env)
    }

    pub fn get_stats(env: Env) -> ImmuneStats {
        load_stats(&env)
    }

    pub fn get_owner(env: Env) -> Address {
        load_owner(&env)
    }
}

// -------------------------------------------------------------------------
// Internal Helpers
// -------------------------------------------------------------------------

fn advance_epoch(env: &Env, key: &DataKey, current: u64) -> u64 {
    let next = current.saturating_add(1);
    env.storage().persistent().set(key, &next);
    bump_persistent(env, key);
    next
}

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

fn load_quorum(env: &Env) -> u32 {
    env.storage().instance().get(&DataKey::Quorum).unwrap_or(1)
}

fn load_ttl(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::DefaultTtlLedgers)
        .unwrap_or(DEFAULT_THREAT_TTL_LEDGERS)
}

fn load_stats(env: &Env) -> ImmuneStats {
    env.storage()
        .instance()
        .get(&DataKey::Stats)
        .unwrap_or(ImmuneStats {
            accredited_vaults: 0,
            total_reports: 0,
            active_blocks: 0,
            cleared_threats: 0,
            attacks_prevented: 0,
        })
}

fn compute_target_hash(env: &Env, target: &Address) -> BytesN<32> {
    let mut pre = Bytes::from_slice(env, b"SF_THREAT_V1");
    pre.append(&target.clone().to_xdr(env));
    env.crypto().sha256(&pre).into()
}

fn index_target(env: &Env, target: &Address) {
    // Reading the target also surfaces archived ledger state requiring restore;
    // do not bootstrap an archived threat as though it had never existed.
    let _: Option<ThreatRecord> = env.storage().persistent().get(&DataKey::Threat(target.clone()));
    let key = DataKey::ThreatTarget(compute_target_hash(env, target));
    env.storage().persistent().set(&key, target);
    env.storage().persistent().extend_ttl(&key, BUMP_TO, BUMP_TO);
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger};

    #[test]
    fn legacy_hash_queries_fail_closed_until_owner_indexes_target() {
        let env = Env::default(); env.mock_all_auths();
        let hub = env.register(SoroFenceImmuneRegistry, (Address::generate(&env), 1u32, 100u32));
        let client = SoroFenceImmuneRegistryClient::new(&env, &hub);
        let vault = Address::generate(&env); let target = Address::generate(&env);
        let other = Address::generate(&env); let hash = compute_target_hash(&env, &target);
        client.set_vault_accredited(&vault, &true);
        let evidence = BytesN::from_array(&env, &[1; 32]);
        let record = client.report_threat(&vault, &target, &1, &1, &evidence);
        env.as_contract(&hub, || {
            env.storage().instance().remove(&DataKey::HashIndexVersion);
            env.storage().persistent().remove(&DataKey::ThreatTarget(hash.clone()));
        });
        assert!(client.is_hash_blocked(&hash));
        assert!(client.is_hash_blocked(&compute_target_hash(&env, &other)));
        client.index_legacy_target(&other);
        assert!(!client.is_hash_blocked(&compute_target_hash(&env, &other)));
        assert_eq!(client.report_threat(&vault, &target, &9, &9, &evidence), record);
        assert!(client.is_hash_blocked(&hash));
        client.configure(&2, &100);
        assert!(!client.is_hash_blocked(&hash));
        client.clear_threat(&target);
        assert!(!client.is_hash_blocked(&hash));
    }

    #[test]
    fn quorum_changes_apply_to_both_views_and_telemetry_requires_active_block() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(100);
        let owner = Address::generate(&env);
        let hub = env.register(SoroFenceImmuneRegistry, (owner, 1u32, 100u32));
        let client = SoroFenceImmuneRegistryClient::new(&env, &hub);
        let a = Address::generate(&env);
        let b = Address::generate(&env);
        let target = Address::generate(&env);
        let hash = compute_target_hash(&env, &target);
        let evidence = BytesN::from_array(&env, &[1; 32]);
        client.set_vault_accredited(&a, &true);
        client.set_vault_accredited(&b, &true);
        assert_eq!(client.try_record_prevented(&a, &target), Err(Ok(Error::ThreatNotBlocked)));
        client.report_threat(&a, &target, &1, &1, &evidence);
        assert!(client.is_blocked(&target) && client.is_hash_blocked(&hash));
        client.configure(&3, &100);
        assert!(!client.is_blocked(&target) && !client.is_hash_blocked(&hash));
        assert!(!client.report_threat(&a, &target, &1, &1, &evidence).blocked);
        assert!(!client.report_threat(&b, &target, &1, &1, &evidence).blocked);
        assert_eq!(client.try_record_prevented(&a, &target), Err(Ok(Error::ThreatNotBlocked)));
        client.configure(&1, &100);
        assert!(client.is_blocked(&target) && client.is_hash_blocked(&hash));
        client.record_prevented(&a, &target);
        client.clear_threat(&target);
        assert!(!client.is_blocked(&target) && !client.is_hash_blocked(&hash));
        assert_eq!(client.try_record_prevented(&a, &target), Err(Ok(Error::ThreatNotBlocked)));
        client.report_threat(&a, &target, &1, &1, &evidence);
        env.ledger().set_sequence_number(201);
        assert!(!client.is_blocked(&target) && !client.is_hash_blocked(&hash));
        assert_eq!(client.try_record_prevented(&a, &target), Err(Ok(Error::ThreatNotBlocked)));
        assert_eq!(client.get_stats().attacks_prevented, 1);
    }

    #[test]
    fn accepted_votes_keep_epoch_alive_with_active_threat() {
        use soroban_sdk::testutils::storage::Persistent as _;
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(100);
        let owner = Address::generate(&env);
        let hub = env.register(SoroFenceImmuneRegistry, (owner, 2u32, BUMP_TO));
        let client = SoroFenceImmuneRegistryClient::new(&env, &hub);
        let a = Address::generate(&env);
        let b = Address::generate(&env);
        let target = Address::generate(&env);
        let evidence = BytesN::from_array(&env, &[1; 32]);
        client.set_vault_accredited(&a, &true);
        client.set_vault_accredited(&b, &true);
        client.report_threat(&a, &target, &1, &1, &evidence);
        client.clear_threat(&target);
        client.report_threat(&a, &target, &1, &1, &evidence);
        env.ledger().set_sequence_number(100 + BUMP_TO - BUMP_THRESHOLD + 1);
        let rec = client.report_threat(&b, &target, &1, &1, &evidence);
        assert_eq!(rec.reports, 2);
        assert_eq!(rec.expires_at_ledger, 100 + BUMP_TO);
        env.as_contract(&hub, || {
            let epoch = DataKey::ThreatEpoch(target.clone());
            assert_eq!(env.storage().persistent().get::<_, u64>(&epoch), Some(2));
            assert_eq!(env.storage().persistent().get_ttl(&epoch), BUMP_TO);
            assert_eq!(env.storage().persistent().get_ttl(&DataKey::Threat(target.clone())), BUMP_TO);
        });
        assert_eq!(client.report_threat(&a, &target, &9, &9, &evidence), rec);
    }

    #[test]
    fn reused_votes_cover_the_full_new_round_after_clearance() {
        use soroban_sdk::testutils::storage::Persistent as _;
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(100);
        let owner = Address::generate(&env);
        let hub = env.register(SoroFenceImmuneRegistry, (owner, 1u32, BUMP_TO));
        let client = SoroFenceImmuneRegistryClient::new(&env, &hub);
        let reporter = Address::generate(&env);
        let target = Address::generate(&env);
        let evidence = BytesN::from_array(&env, &[1; 32]);
        client.set_vault_accredited(&reporter, &true);
        client.report_threat(&reporter, &target, &1, &1, &evidence);
        client.clear_threat(&target);
        env.ledger().set_sequence_number(100 + 40 * DAY_IN_LEDGERS);
        let rec = client.report_threat(&reporter, &target, &1, &1, &evidence);
        assert_eq!(rec.reports, 1);
        env.as_contract(&hub, || {
            for key in [DataKey::VaultVote(target.clone(), reporter.clone()), DataKey::ThreatEpoch(target.clone()),
                DataKey::Threat(target.clone()), DataKey::ThreatTarget(compute_target_hash(&env, &target))] {
                assert_eq!(env.storage().persistent().get_ttl(&key), BUMP_TO);
            }
        });
        assert_eq!(client.report_threat(&reporter, &target, &9, &9, &evidence), rec);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #4)")]
    fn rejects_oversized_ttl() {
        let env = Env::default();
        let owner = Address::generate(&env);
        env.register(SoroFenceImmuneRegistry, (&owner, &1u32, &(BUMP_TO + 1)));
    }

    #[test]
    fn accepts_default_and_maximum_lifetime() {
        for (ttl, expected) in [(0u32, DEFAULT_THREAT_TTL_LEDGERS), (BUMP_TO, BUMP_TO)] {
            let env = Env::default();
            env.mock_all_auths();
            env.ledger().with_mut(|l| l.sequence_number = 100);
            let owner = Address::generate(&env);
            let reg = env.register(SoroFenceImmuneRegistry, (&owner, &0u32, &ttl));
            let client = SoroFenceImmuneRegistryClient::new(&env, &reg);
            let vault = Address::generate(&env);
            let target = Address::generate(&env);
            client.set_vault_accredited(&vault, &true);
            let evidence = BytesN::from_array(&env, &[1; 32]);
            let record = client.report_threat(&vault, &target, &1, &2, &evidence);
            assert!(record.blocked);
            assert_eq!(record.expires_at_ledger, 100 + expected);
        }
    }

    #[test]
    fn test_immune_registry_quorum_ttl_and_clear() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| {
            l.sequence_number = 1000;
        });

        let owner = Address::generate(&env);
        let vault_a = Address::generate(&env);
        let vault_b = Address::generate(&env);
        let unaccredited = Address::generate(&env);
        let attacker = Address::generate(&env);

        let reg_id = env.register(SoroFenceImmuneRegistry, (&owner, &2u32, &500u32));
        let client = SoroFenceImmuneRegistryClient::new(&env, &reg_id);

        assert_eq!(
            client.try_configure(&2, &(BUMP_TO + 1)),
            Err(Ok(Error::InvalidTtl))
        );
        client.set_vault_accredited(&vault_a, &true);
        client.set_vault_accredited(&vault_b, &true);
        assert!(client.is_vault_accredited(&vault_a));
        assert_eq!(client.get_stats().accredited_vaults, 2);

        let ev = BytesN::from_array(&env, &[0xAB; 32]);

        // Unaccredited caller rejected
        assert_eq!(
            client.try_report_threat(&unaccredited, &attacker, &10, &20, &ev),
            Err(Ok(Error::VaultNotAccredited))
        );

        // Vote #1 from Vault A -> reports=1 < quorum=2 -> not blocked yet
        let r1 = client.report_threat(&vault_a, &attacker, &10, &20, &ev);
        assert_eq!(r1.reports, 1);
        assert!(!r1.blocked);
        assert!(!client.is_blocked(&attacker));

        // Duplicate vote from Vault A does NOT inflate report count
        let r_dup = client.report_threat(&vault_a, &attacker, &10, &20, &ev);
        assert_eq!(r_dup.reports, 1);
        assert!(!client.is_blocked(&attacker));

        // Vote #2 from Vault B -> quorum=2 reached -> collective immunity ACTIVE!
        let r2 = client.report_threat(&vault_b, &attacker, &10, &20, &ev);
        assert_eq!(r2.reports, 2);
        assert!(r2.blocked);
        assert!(client.is_blocked(&attacker));
        assert!(client.is_hash_blocked(&r2.target_hash));
        assert_eq!(client.get_stats().active_blocks, 1);

        env.ledger().with_mut(|l| l.sequence_number = 1500);
        assert!(client.is_blocked(&attacker));
        assert!(client.is_hash_blocked(&r2.target_hash));
        assert_eq!(client.get_stats().total_reports, 2);

        // Expiry after TTL (1000 + 500 = 1500) -> auto-decays at ledger 1501
        env.ledger().with_mut(|l| l.sequence_number = 1501);
        assert!(!client.is_blocked(&attacker));
        assert!(!client.is_hash_blocked(&r2.target_hash));

        // Re-report at ledger 1501 (quorum=1 mode) and clear false positive
        client.configure(&1u32, &500u32);
        let r3 = client.report_threat(&vault_a, &attacker, &10, &20, &ev);
        assert!(r3.blocked);
        assert!(client.is_blocked(&attacker));

        assert_eq!(client.get_stats().active_blocks, 1);
        client.clear_threat(&attacker);
        client.clear_threat(&attacker);
        assert_eq!(client.get_stats().active_blocks, 0);
        assert!(!client.is_hash_blocked(&r3.target_hash));
        assert!(!client.is_blocked(&attacker));
        assert_eq!(client.get_stats().cleared_threats, 1);

        // Epoch-scoped votes: same two vaults can re-block attacker with quorum=2 after clear!
        client.configure(&2u32, &500u32);
        let r4a = client.report_threat(&vault_a, &attacker, &10, &20, &ev);
        assert_eq!(r4a.reports, 1);
        env.as_contract(&reg_id, || {
            let key = DataKey::ThreatEpoch(attacker.clone());
            // Round 1 expired, round 2 was cleared, round 3 is now pending.
            assert_eq!(env.storage().persistent().get::<_, u64>(&key), Some(3));
        });
        assert!(!r4a.blocked);
        let expiry_before_dup = r4a.expires_at_ledger;
        env.ledger().with_mut(|l| l.sequence_number = 1520);
        let r4_dup = client.report_threat(&vault_a, &attacker, &10, &99, &ev);
        assert_eq!(r4_dup.reports, 1);
        assert_eq!(r4_dup.expires_at_ledger, expiry_before_dup);
        assert_eq!(r4_dup.reason_code, 20);
        let r4b = client.report_threat(&vault_b, &attacker, &10, &20, &ev);
        assert_eq!(r4b.reports, 2);
        assert!(r4b.blocked);
        assert_eq!(client.get_stats().total_reports, 5);
        assert_eq!(client.get_stats().active_blocks, 1);
        assert!(client.is_blocked(&attacker));

        // A new round after expiry requires both votes again. A pending
        // clearance also discards the earlier severity and evidence.
        env.ledger()
            .with_mut(|l| l.sequence_number = r4b.expires_at_ledger + 1);
        let pending = client.report_threat(&vault_a, &attacker, &10, &20, &ev);
        assert_eq!(pending.reports, 1);
        assert!(!pending.blocked);
        assert_eq!(client.get_stats().active_blocks, 0);
        assert!(!client.is_hash_blocked(&pending.target_hash));
        client.clear_threat(&attacker);
        let fresh = BytesN::from_array(&env, &[0xCD; 32]);
        let restarted = client.report_threat(&vault_a, &attacker, &2, &3, &fresh);
        assert_eq!(restarted.reports, 1);
        assert_eq!(restarted.severity, 2);
        assert_eq!(restarted.last_evidence_hash, fresh);
        assert!(!restarted.blocked);
        assert_eq!(client.get_stats().cleared_threats, 2);
    }
}
