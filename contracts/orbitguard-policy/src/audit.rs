use super::*;
use crate::storage::bump_instance;

pub(super) fn load_audit_chain(env: &Env) -> AuditChainHead {
    env.storage()
        .instance()
        .get(&DataKey::AuditChain)
        .unwrap_or(AuditChainHead {
            seq: 0,
            head: BytesN::from_array(env, &[0u8; 32]),
            last_ledger: 0,
            last_timestamp: 0,
        })
}

/// Advance the O(1) rolling SHA-256 cryptographic audit hash-chain in instance storage.
#[allow(clippy::too_many_arguments)]
pub(super) fn advance_audit_chain(
    env: &Env,
    event_kind: u32,
    reason: DenyReason,
    amount: i128,
    cap_id: &BytesN<32>,
    agent: &Address,
    merchant: &Address,
) -> Result<AuditChainHead, Error> {
    let prev = load_audit_chain(env);
    let next_seq = prev.seq.checked_add(1).ok_or(Error::Overflow)?;
    let ledger = env.ledger().sequence();
    let timestamp = env.ledger().timestamp();

    let agent_hash: BytesN<32> = env.crypto().sha256(&agent.to_xdr(env)).to_bytes();
    let merchant_hash: BytesN<32> = env.crypto().sha256(&merchant.to_xdr(env)).to_bytes();

    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_slice(env, b"SF_AUDIT_V1"));
    preimage.append(&Bytes::from_slice(env, &prev.head.to_array()));
    preimage.append(&Bytes::from_slice(env, &next_seq.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &ledger.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &timestamp.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &event_kind.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &(reason as u32).to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &amount.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &cap_id.to_array()));
    preimage.append(&Bytes::from_slice(env, &agent_hash.to_array()));
    preimage.append(&Bytes::from_slice(env, &merchant_hash.to_array()));

    let new_head: BytesN<32> = env.crypto().sha256(&preimage).to_bytes();
    let updated = AuditChainHead {
        seq: next_seq,
        head: new_head.clone(),
        last_ledger: ledger,
        last_timestamp: timestamp,
    };
    env.storage().instance().set(&DataKey::AuditChain, &updated);
    bump_instance(env);

    AuditChainAdvanced {
        seq: next_seq,
        prev_head: prev.head,
        new_head,
        event_kind,
        reason,
        amount,
        cap_id: cap_id.clone(),
        agent: agent.clone(),
        merchant: merchant.clone(),
        ledger,
        timestamp,
    }
    .publish(env);
    Ok(updated)
}
