use soroban_sdk::{contracterror, panic_with_error, Address, Env};

use crate::{DataKey, Error};

pub fn require_owner(env: &Env) -> Address {
    let owner: Address = env
        .storage()
        .instance()
        .get(&DataKey::Owner)
        .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
    owner.require_auth();
    owner
}

pub fn write_balance(env: &Env, amount: i128) {
    env.storage().persistent().set(&DataKey::Balance, &amount);
}
