#![no_std]
use soroban_sdk::{contract, contracterror, contractimpl, contractmeta, contracttype, Address, Env};

use crate::guard::require_owner;

mod guard;

contractmeta!(key = "binver", val = "1.0.0");

#[contracttype]
pub enum DataKey {
    Owner,
    Balance,
}

#[contracterror]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
}

#[contract]
pub struct MultiFileVault;

#[contractimpl]
impl MultiFileVault {
    /// Safe: authorization lives in a helper in a sibling module (imported with `use`).
    pub fn safe_deposit(env: Env, amount: i128) {
        require_owner(&env);
        let prev: i128 = env.storage().persistent().get(&DataKey::Balance).unwrap_or(0);
        let next = prev.checked_add(amount).unwrap_or(prev);
        env.storage().persistent().set(&DataKey::Balance, &next);
        env.storage().instance().extend_ttl(100, 1000);
        env.storage().persistent().extend_ttl(&DataKey::Balance, 100, 1000);
    }

    /// Vulnerable: reaches a storage write in guard.rs via a qualified crate path, no auth.
    pub fn unsafe_withdraw(env: Env, amount: i128) {
        crate::guard::write_balance(&env, amount);
    }

    /// Vulnerable: same write reached through `guard::write_balance(..)`.
    pub fn unsafe_qualified(env: Env, amount: i128) {
        guard::write_balance(&env, amount);
    }
}
