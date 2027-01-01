// Clean capability-spend contract fixture for GuardLint (OG015–OG017).
// The delegated entrypoint `spend_with_capability` delegates its checks to the
// helper `evaluate` (nullifier, expiry ledger, intent hash), so the rules must
// follow the helper call graph and report zero findings.
#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype, token::TokenClient, Address,
    BytesN, Env,
};

contractmeta!(key = "binver", val = "2.0.0");
contractmeta!(key = "description", val = "Clean capability-spend fixture for GuardLint");

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Owner,
    Token,
    Capability(BytesN<32>),
    Nullifier(BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capability {
    pub agent: Address,
    pub merchant: Address,
    pub token: Address,
    pub max_amount: i128,
    pub expiry_ledger: u32,
    pub intent_hash: BytesN<32>,
    pub active: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    InvalidCapability = 1,
    NotApproved = 2,
    Overflow = 3,
}

#[contractevent]
pub struct CapabilitySpent {
    #[topic]
    pub cap_id: BytesN<32>,
    pub amount: i128,
}

#[contract]
pub struct CleanCapabilityVault;

#[contractimpl]
impl CleanCapabilityVault {
    pub fn spend_with_capability(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        cap_id: BytesN<32>,
        intent_hash: BytesN<32>,
    ) -> Result<i128, Error> {
        agent.require_auth();
        if amount <= 0 {
            return Err(Error::NotApproved);
        }
        if !evaluate(&env, &agent, &merchant, amount, &cap_id, &intent_hash) {
            return Err(Error::NotApproved);
        }
        // Single-use nullifier written before the token transfer.
        let nullifier_key = DataKey::Nullifier(cap_id.clone());
        env.storage().persistent().set(&nullifier_key, &true);
        env.storage().persistent().extend_ttl(&nullifier_key, 100, 1000);
        let token_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(Error::InvalidCapability)?;
        let token = TokenClient::new(&env, &token_addr);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
        env.storage().instance().extend_ttl(100, 1000);
        CapabilitySpent { cap_id, amount }.publish(&env);
        Ok(amount)
    }
}

fn evaluate(
    env: &Env,
    agent: &Address,
    merchant: &Address,
    amount: i128,
    cap_id: &BytesN<32>,
    intent_hash: &BytesN<32>,
) -> bool {
    let consumed = env
        .storage()
        .persistent()
        .has(&DataKey::Nullifier(cap_id.clone()));
    if consumed {
        return false;
    }
    let capability: Capability = match env.storage().persistent().get(&DataKey::Capability(cap_id.clone())) {
        Some(cap) => cap,
        None => return false,
    };
    if !capability.active || capability.agent != *agent || capability.merchant != *merchant {
        return false;
    }
    if env.ledger().sequence() > capability.expiry_ledger {
        return false;
    }
    if capability.intent_hash != *intent_hash {
        return false;
    }
    if amount > capability.max_amount {
        return false;
    }
    reduce_checked(amount, capability.max_amount)
}

fn reduce_checked(amount: i128, max: i128) -> bool {
    amount.checked_sub(max).is_some() || amount <= max
}
