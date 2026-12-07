use soroban_sdk::{Bytes, BytesN, Env, Vec};

pub const MAX_TREE_HEIGHT: u32 = 12;

/// Hash two 32-byte Merkle children with domain separation:
/// SHA256("QPQ_NODE" || left(32) || right(32))
pub fn hash_node(env: &Env, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 72];
    buf[0..8].copy_from_slice(b"QPQ_NODE");
    buf[8..40].copy_from_slice(left);
    buf[40..72].copy_from_slice(right);
    let bytes = Bytes::from_slice(env, &buf);
    env.crypto().sha256(&bytes).to_array()
}

/// Verify a Merkle authentication path for `leaf_hash` at `leaf_index` against `expected_root`.
pub fn verify_merkle_proof(
    env: &Env,
    leaf_hash: &BytesN<32>,
    leaf_index: u32,
    proof: &Vec<BytesN<32>>,
    tree_height: u32,
    expected_root: &BytesN<32>,
) -> bool {
    if tree_height == 0 || tree_height > MAX_TREE_HEIGHT {
        return false;
    }
    if proof.len() != tree_height {
        return false;
    }
    let max_leaves = 1u32 << tree_height;
    if leaf_index >= max_leaves {
        return false;
    }

    let mut current = leaf_hash.to_array();
    let mut idx = leaf_index;

    for level in 0..tree_height {
        let sibling = proof.get(level).unwrap().to_array();
        if (idx & 1) == 0 {
            current = hash_node(env, &current, &sibling);
        } else {
            current = hash_node(env, &sibling, &current);
        }
        idx >>= 1;
    }

    current == expected_root.to_array()
}
