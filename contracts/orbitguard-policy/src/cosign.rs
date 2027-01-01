use super::*;

pub(super) fn load_cosigner(env: &Env, agent: &Address) -> Option<CosignerConfig> {
    env.storage()
        .persistent()
        .get(&DataKey::Cosigner(agent.clone()))
}

pub(super) fn requires_cosigner(env: &Env, agent: &Address, amount: i128) -> bool {
    match load_cosigner(env, agent) {
        Some(cfg) => cfg.enabled && amount > cfg.fast_lane_limit,
        None => false,
    }
}

/// Compute canonical 32-byte SHA-256 digest signed by Tier-2 semantic firewall co-signer.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_cosign_digest_internal(
    env: &Env,
    contract: &Address,
    agent: &Address,
    merchant: &Address,
    amount: i128,
    intent_hash: &BytesN<32>,
    expiry_ledger: u32,
) -> BytesN<32> {
    let mut pre = Bytes::from_slice(env, b"SF_COSIGN_V1");
    pre.append(&contract.to_xdr(env));
    pre.append(&agent.to_xdr(env));
    pre.append(&merchant.to_xdr(env));
    pre.append(&Bytes::from_slice(env, &amount.to_be_bytes()));
    pre.append(&Bytes::from_slice(env, &intent_hash.to_array()));
    pre.append(&Bytes::from_slice(env, &expiry_ledger.to_be_bytes()));
    env.crypto().sha256(&pre).to_bytes()
}
