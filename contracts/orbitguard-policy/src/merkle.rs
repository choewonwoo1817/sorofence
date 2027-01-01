use super::*;

/// Verify a salted sorted-pair SHA-256 Merkle inclusion proof (`<= MAX_MERKLE_DEPTH` levels).
pub(super) fn verify_merkle_internal(
    env: &Env,
    root: &BytesN<32>,
    merchant: &Address,
    leaf_salt: &BytesN<32>,
    proof: &Vec<BytesN<32>>,
) -> bool {
    if proof.len() > MAX_MERKLE_DEPTH {
        return false;
    }
    let mut leaf_pre = Bytes::from_slice(env, b"SF_MERKLE_LEAF_V1");
    leaf_pre.append(&merchant.to_xdr(env));
    leaf_pre.append(&Bytes::from_slice(env, &leaf_salt.to_array()));
    let mut cur: BytesN<32> = env.crypto().sha256(&leaf_pre).to_bytes();

    for sibling in proof.iter() {
        let cur_arr = cur.to_array();
        let sib_arr = sibling.to_array();
        let mut node_pre = Bytes::from_slice(env, b"SF_MERKLE_NODE_V1");
        if cur_arr <= sib_arr {
            node_pre.append(&Bytes::from_slice(env, &cur_arr));
            node_pre.append(&Bytes::from_slice(env, &sib_arr));
        } else {
            node_pre.append(&Bytes::from_slice(env, &sib_arr));
            node_pre.append(&Bytes::from_slice(env, &cur_arr));
        }
        cur = env.crypto().sha256(&node_pre).to_bytes();
    }
    cur == *root
}
