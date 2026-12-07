#![cfg(test)]

extern crate std;

use quasarpq_account::contract::{
    AuthMode, QuasarAccount, QuasarAccountClient, QuasarError, QuasarSignature,
};
use soroban_sdk::auth::CustomAccountInterface;
use quasarpq_account::merkle::hash_node;
use quasarpq_account::wots::{
    chain_step, message_to_digits, WOTS_LEN, WOTS_N, WOTS_SIG_BYTES, WOTS_W,
};
use soroban_sdk::{
    auth::{Context, ContractContext},
    crypto::Hash,
    Address, Bytes, BytesN, Env, Symbol, Vec,
};

fn derive_sk_element(env: &Env, master_seed: &[u8; 32], leaf_idx: u32, chain_idx: u8) -> [u8; 32] {
    let mut buf = [0u8; 42];
    buf[0..5].copy_from_slice(b"QPQSK");
    buf[5..37].copy_from_slice(master_seed);
    buf[37..41].copy_from_slice(&leaf_idx.to_be_bytes());
    buf[41] = chain_idx;
    let bytes = Bytes::from_slice(env, &buf);
    env.crypto().sha256(&bytes).to_array()
}

fn wots_leaf_pk_hash(
    env: &Env,
    master_seed: &[u8; 32],
    pub_seed: &BytesN<32>,
    leaf_idx: u32,
) -> BytesN<32> {
    let mut pk_buf = [0u8; 6 + WOTS_SIG_BYTES];
    pk_buf[0..6].copy_from_slice(b"QPQ_PK");

    for chain_idx in 0..WOTS_LEN {
        let mut cur = derive_sk_element(env, master_seed, leaf_idx, chain_idx as u8);
        for step in 0..(WOTS_W - 1) {
            cur = chain_step(env, pub_seed, leaf_idx, chain_idx as u8, step, &cur);
        }
        let out_start = 6 + chain_idx * WOTS_N;
        pk_buf[out_start..out_start + WOTS_N].copy_from_slice(&cur);
    }

    let pk_bytes = Bytes::from_slice(env, &pk_buf);
    env.crypto().sha256(&pk_bytes).into()
}

fn wots_sign(
    env: &Env,
    master_seed: &[u8; 32],
    pub_seed: &BytesN<32>,
    leaf_idx: u32,
    msg_hash: &BytesN<32>,
) -> Bytes {
    let digits = message_to_digits(&msg_hash.to_array());
    let mut sig_arr = [0u8; WOTS_SIG_BYTES];

    for chain_idx in 0..WOTS_LEN {
        let d = digits[chain_idx];
        let mut cur = derive_sk_element(env, master_seed, leaf_idx, chain_idx as u8);
        for step in 0..d {
            cur = chain_step(env, pub_seed, leaf_idx, chain_idx as u8, step, &cur);
        }
        let start = chain_idx * WOTS_N;
        sig_arr[start..start + WOTS_N].copy_from_slice(&cur);
    }

    Bytes::from_slice(env, &sig_arr)
}

fn build_merkle_tree(
    env: &Env,
    master_seed: &[u8; 32],
    pub_seed: &BytesN<32>,
    height: u32,
) -> (BytesN<32>, std::vec::Vec<[u8; 32]>) {
    let num_leaves = 1usize << height;
    let mut nodes = std::vec::Vec::with_capacity(2 * num_leaves);
    let level: std::vec::Vec<[u8; 32]> = (0..num_leaves)
        .map(|i| wots_leaf_pk_hash(env, master_seed, pub_seed, i as u32).to_array())
        .collect();

    nodes.extend_from_slice(&level);
    let mut current_level = level;
    while current_level.len() > 1 {
        let mut next_level = std::vec::Vec::with_capacity(current_level.len() / 2);
        for pair in current_level.chunks(2) {
            next_level.push(hash_node(env, &pair[0], &pair[1]));
        }
        nodes.extend_from_slice(&next_level);
        current_level = next_level;
    }

    (BytesN::from_array(env, &current_level[0]), nodes)
}

fn merkle_proof_for_leaf(
    env: &Env,
    nodes: &[[u8; 32]],
    height: u32,
    leaf_idx: u32,
) -> Vec<BytesN<32>> {
    let mut proof = Vec::new(env);
    let mut level_offset = 0usize;
    let mut level_size = 1usize << height;
    let mut idx = leaf_idx as usize;

    for _ in 0..height {
        let sibling_idx = idx ^ 1;
        proof.push_back(BytesN::from_array(env, &nodes[level_offset + sibling_idx]));
        level_offset += level_size;
        level_size /= 2;
        idx /= 2;
    }
    proof
}

fn dummy_context(env: &Env, contract_id: &Address) -> Vec<Context> {
    let mut contexts = Vec::new(env);
    contexts.push_back(Context::Contract(ContractContext {
        contract: contract_id.clone(),
        fn_name: Symbol::new(env, "rotate_root"),
        args: Vec::new(env),
    }));
    contexts
}

#[test]
fn test_pure_pq_check_auth_and_anti_reuse() {
    let env = Env::default();
    let master_seed = [0x11u8; 32];
    let pub_seed = BytesN::from_array(&env, &[0x22u8; 32]);
    let height = 3u32;

    let (root, nodes) = build_merkle_tree(&env, &master_seed, &pub_seed, height);

    let contract_id = env.register(
        QuasarAccount,
        (root, pub_seed.clone(), height, AuthMode::PurePq, None::<BytesN<32>>),
    );
    let client = QuasarAccountClient::new(&env, &contract_id);

    let payload: Hash<32> = env.crypto().sha256(&Bytes::from_slice(&env, b"quasarpq-msg-1"));
    let msg_hash_bytes: BytesN<32> = payload.to_bytes();

    let leaf_idx = 2u32;
    let wots_sig = wots_sign(&env, &master_seed, &pub_seed, leaf_idx, &msg_hash_bytes);
    let proof = merkle_proof_for_leaf(&env, &nodes, height, leaf_idx);

    let sig = QuasarSignature {
        leaf_index: leaf_idx,
        wots_sig,
        merkle_proof: proof,
        ed25519_sig: None,
    };

    let contexts = dummy_context(&env, &contract_id);
    env.as_contract(&contract_id, || {
        QuasarAccount::__check_auth(env.clone(), payload.clone(), sig.clone(), contexts.clone())
    })
    .unwrap();

    assert!(client.is_leaf_used(&leaf_idx));
    assert_eq!(client.get_used_count(), 1);

    let replay_res = env.as_contract(&contract_id, || {
        QuasarAccount::__check_auth(env.clone(), payload, sig, contexts)
    });
    assert_eq!(replay_res, Err(QuasarError::LeafAlreadyUsed));
}

#[test]
fn test_tampered_message_fails_verification() {
    let env = Env::default();
    let master_seed = [0x33u8; 32];
    let pub_seed = BytesN::from_array(&env, &[0x44u8; 32]);
    let height = 2u32;
    let (root, nodes) = build_merkle_tree(&env, &master_seed, &pub_seed, height);

    let contract_id = env.register(
        QuasarAccount,
        (root, pub_seed.clone(), height, AuthMode::PurePq, None::<BytesN<32>>),
    );
    let client = QuasarAccountClient::new(&env, &contract_id);

    let payload: Hash<32> = env.crypto().sha256(&Bytes::from_slice(&env, b"original"));
    let msg_hash_bytes: BytesN<32> = payload.to_bytes();
    let tampered_payload: Hash<32> = env.crypto().sha256(&Bytes::from_slice(&env, b"tampered"));

    let leaf_idx = 1u32;
    let wots_sig = wots_sign(&env, &master_seed, &pub_seed, leaf_idx, &msg_hash_bytes);
    let proof = merkle_proof_for_leaf(&env, &nodes, height, leaf_idx);

    let sig = QuasarSignature {
        leaf_index: leaf_idx,
        wots_sig,
        merkle_proof: proof,
        ed25519_sig: None,
    };

    let contexts = dummy_context(&env, &contract_id);
    let res = env.as_contract(&contract_id, || {
        QuasarAccount::__check_auth(env.clone(), tampered_payload, sig, contexts)
    });
    assert_eq!(res, Err(QuasarError::InvalidMerkleProof));
    assert!(!client.is_leaf_used(&leaf_idx));
}

#[test]
fn test_rotate_root_resets_generation() {
    let env = Env::default();
    env.mock_all_auths();

    let root1 = BytesN::from_array(&env, &[0x01u8; 32]);
    let seed1 = BytesN::from_array(&env, &[0x02u8; 32]);
    let contract_id = env.register(
        QuasarAccount,
        (root1, seed1, 4u32, AuthMode::PurePq, None::<BytesN<32>>),
    );
    let client = QuasarAccountClient::new(&env, &contract_id);

    let root2 = BytesN::from_array(&env, &[0x03u8; 32]);
    let seed2 = BytesN::from_array(&env, &[0x04u8; 32]);
    client.rotate_root(&root2, &seed2, &4u32);

    let cfg = client.get_config();
    assert_eq!(cfg.merkle_root, root2);
    assert_eq!(cfg.generation, 1);
    assert_eq!(client.get_used_count(), 0);
}

#[test]
fn test_deterministic_vector_parity() {
    let env = Env::default();
    let master_seed = [0x11u8; 32];
    let pub_seed = BytesN::from_array(&env, &[0x22u8; 32]);
    let (root, _) = build_merkle_tree(&env, &master_seed, &pub_seed, 3);
    let root_arr = root.to_array();
    let mut hex_str = std::string::String::with_capacity(64);
    for b in root_arr {
        use std::fmt::Write;
        let _ = write!(&mut hex_str, "{:02x}", b);
    }
    std::println!("RUST_MERKLE_ROOT_H3={}", hex_str);
    assert_eq!(hex_str.len(), 64);
}
