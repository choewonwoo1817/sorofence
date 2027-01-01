#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, vec, Address, BytesN, Env, IntoVal, Symbol,
    Val,
};

/// A buyer registers this address as a single vault principal. Two independent
/// accounts may exercise its grants. There is no shared worker signing secret.
#[contract]
pub struct AgentPair;

#[contracttype]
struct Route {
    vault: Address,
    primary: Address,
    backup: Address,
}

#[contractimpl]
impl AgentPair {
    pub fn __constructor(env: Env, vault: Address, primary: Address, backup: Address) {
        assert!(primary != backup);
        env.storage().instance().set(
            &symbol_short!("route"),
            &Route {
                vault,
                primary,
                backup,
            },
        );
    }

    /// The vault remains the only writer of the consumption record. Forward
    /// the worker's signed terms verbatim and return the original vault receipt.
    pub fn pay(
        env: Env,
        worker: Address,
        merchant: Address,
        amount: i128,
        grant: BytesN<32>,
        intent: BytesN<32>,
    ) -> Val {
        let route: Route = env
            .storage()
            .instance()
            .get(&symbol_short!("route"))
            .unwrap();
        assert!(worker == route.primary || worker == route.backup);
        worker.require_auth();
        let args = vec![
            &env,
            env.current_contract_address().into_val(&env),
            merchant.into_val(&env),
            amount.into_val(&env),
            grant.into_val(&env),
            intent.into_val(&env),
        ];
        env.invoke_contract(
            &route.vault,
            &Symbol::new(&env, "spend_with_capability"),
            args,
        )
    }
}
