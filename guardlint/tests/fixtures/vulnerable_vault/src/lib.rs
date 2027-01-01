// Deliberately vulnerable Soroban-style contract used ONLY as a GuardLint test
// fixture. Every function here is bad on purpose.
#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Address, Bytes, Env, IntoVal};

const LEAKED_PLACEHOLDER: &str = "-----BEGIN PRIVATE KEY-----";

#[contract]
pub struct VulnerableVault;

#[contractimpl]
impl VulnerableVault {
    // OG004 (public initializer without guard), OG006 (untyped keys), OG005 (no TTL anywhere)
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&symbol_short!("admin"), &admin);
        env.storage().instance().set(&symbol_short!("total"), &0i128);
    }

    // OG001 (no require_auth), OG002 (unwrap), OG006, OG007 (unchecked arithmetic)
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        let balance: i128 = env
            .storage()
            .persistent()
            .get(&symbol_short!("bal"))
            .unwrap();
        env.storage()
            .persistent()
            .set(&symbol_short!("bal"), &(balance - amount));
        let total: i128 = env
            .storage()
            .instance()
            .get(&symbol_short!("total"))
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&symbol_short!("total"), &(total + amount));
        let _ = (to, LEAKED_PLACEHOLDER);
    }

    // OG003 (arbitrary dynamic call), OG012 (raw slice without length check)
    pub fn forward(env: Env, target: Address, payload: Bytes) {
        let head = payload.slice(0..32);
        let _ = env.invoke_contract::<i128>(&target, &symbol_short!("call"), (head,).into_val(&env));
    }

    // OG008 (bare panic!), OG009 (deprecated publish), OG011 (unbounded while loop)
    pub fn spin(env: Env, limit: u32) {
        let mut i = 0u32;
        while i < limit {
            i += 1;
        }
        env.events().publish((symbol_short!("spin"),), i);
        if i == 0 {
            panic!("spin failed");
        }
    }

    // OG013 (privileged path without owner auth)
    pub fn upgrade(env: Env, hash: Bytes) {
        let _ = (env, hash);
    }

    // OG015, OG016, OG017 — delegated spend entrypoint with no single-use
    // nullifier, no expiry check and no intent/parameter binding.
    pub fn spend_for(env: Env, agent: Address, merchant: Address, amount: i128) {
        agent.require_auth();
        let token = soroban_sdk::token::TokenClient::new(&env, &merchant);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
    }

    // OG018 — sub-delegates a capability without monotonic attenuation or budget conservation.
    pub fn delegate_capability(env: Env, parent_agent: Address, sub_agent: Address, child_amount: i128) {
        parent_agent.require_auth();
        env.storage().persistent().set(&sub_agent, &child_amount);
    }

    // OG019 — custom account __check_auth without signature verification or auth_contexts scoping.
    pub fn __check_auth(env: Env, payload: Bytes, sig: Bytes) {
        let _ = (env, payload, sig);
    }

    // OG020 — Merkle proof verifier without depth cap or leaf/node domain separation.
    pub fn verify_merkle_unsafe(env: Env, root: Bytes, proof: soroban_sdk::Vec<Bytes>) -> bool {
        let mut cur = root.clone();
        for sib in proof.iter() {
            cur.append(&sib);
        }
        cur == root
    }
}
