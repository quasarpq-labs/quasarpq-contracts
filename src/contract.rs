use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Bytes, BytesN, Env, Vec,
};

use crate::merkle::{verify_merkle_proof, MAX_TREE_HEIGHT};
use crate::wots::recover_wots_leaf_hash;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum QuasarError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidTreeHeight = 3,
    MissingEd25519Key = 4,
    LeafAlreadyUsed = 5,
    InvalidWotsSignature = 6,
    InvalidMerkleProof = 7,
    MissingEd25519Signature = 8,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AuthMode {
    PurePq = 0,
    Hybrid = 1,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuasarConfig {
    pub merkle_root: BytesN<32>,
    pub pub_seed: BytesN<32>,
    pub tree_height: u32,
    pub mode: AuthMode,
    pub ed25519_pubkey: Option<BytesN<32>>,
    pub generation: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuasarSignature {
    pub leaf_index: u32,
    pub wots_sig: Bytes,
    pub merkle_proof: Vec<BytesN<32>>,
    pub ed25519_sig: Option<BytesN<64>>,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    UsedLeaf(u32, u32), // (generation, leaf_index)
    UsedCount,
}

const INSTANCE_LIFETIME_THRESHOLD: u32 = 100_000;
const INSTANCE_BUMP_AMOUNT: u32 = 500_000;
const PERSISTENT_LIFETIME_THRESHOLD: u32 = 100_000;
const PERSISTENT_BUMP_AMOUNT: u32 = 500_000;

#[contract]
pub struct QuasarAccount;

#[contractimpl]
impl QuasarAccount {
    /// Atomically initialize the QuasarPQ post-quantum account vault on deployment.
    pub fn __constructor(
        env: Env,
        merkle_root: BytesN<32>,
        pub_seed: BytesN<32>,
        tree_height: u32,
        mode: AuthMode,
        ed25519_pubkey: Option<BytesN<32>>,
    ) -> Result<(), QuasarError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(QuasarError::AlreadyInitialized);
        }
        if tree_height == 0 || tree_height > MAX_TREE_HEIGHT {
            return Err(QuasarError::InvalidTreeHeight);
        }
        if mode == AuthMode::Hybrid && ed25519_pubkey.is_none() {
            return Err(QuasarError::MissingEd25519Key);
        }

        let config = QuasarConfig {
            merkle_root,
            pub_seed,
            tree_height,
            mode,
            ed25519_pubkey,
            generation: 0,
        };
        env.storage().instance().set(&DataKey::Config, &config);
        env.storage().instance().set(&DataKey::UsedCount, &0u32);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Rotate to a fresh Merkle root (requires self-auth via __check_auth).
    pub fn rotate_root(
        env: Env,
        new_merkle_root: BytesN<32>,
        new_pub_seed: BytesN<32>,
        new_tree_height: u32,
    ) -> Result<(), QuasarError> {
        env.current_contract_address().require_auth();

        let mut config: QuasarConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(QuasarError::NotInitialized)?;

        if new_tree_height == 0 || new_tree_height > MAX_TREE_HEIGHT {
            return Err(QuasarError::InvalidTreeHeight);
        }

        config.merkle_root = new_merkle_root;
        config.pub_seed = new_pub_seed;
        config.tree_height = new_tree_height;
        config.generation += 1;

        env.storage().instance().set(&DataKey::Config, &config);
        env.storage().instance().set(&DataKey::UsedCount, &0u32);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Return current vault configuration.
    pub fn get_config(env: Env) -> Result<QuasarConfig, QuasarError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(QuasarError::NotInitialized)
    }

    /// Check whether a specific leaf index has already been spent in the current generation.
    pub fn is_leaf_used(env: Env, leaf_index: u32) -> Result<bool, QuasarError> {
        let config: QuasarConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(QuasarError::NotInitialized)?;
        Ok(env
            .storage()
            .persistent()
            .has(&DataKey::UsedLeaf(config.generation, leaf_index)))
    }

    /// Return how many OTS leaves have been spent in the current generation.
    pub fn get_used_count(env: Env) -> Result<u32, QuasarError> {
        if !env.storage().instance().has(&DataKey::Config) {
            return Err(QuasarError::NotInitialized);
        }
        Ok(env
            .storage()
            .instance()
            .get(&DataKey::UsedCount)
            .unwrap_or(0))
    }
}

#[contractimpl]
impl CustomAccountInterface for QuasarAccount {
    type Signature = QuasarSignature;
    type Error = QuasarError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Self::Signature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let config: QuasarConfig = env
            .storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(QuasarError::NotInitialized)?;

        // 1. Anti-reuse guard: reject any leaf index already spent in this generation.
        let leaf_key = DataKey::UsedLeaf(config.generation, signatures.leaf_index);
        if env.storage().persistent().has(&leaf_key) {
            return Err(QuasarError::LeafAlreadyUsed);
        }

        // 2. If Hybrid mode, verify classical Ed25519 signature over signature_payload.
        if config.mode == AuthMode::Hybrid {
            let ed_pk = config
                .ed25519_pubkey
                .ok_or(QuasarError::MissingEd25519Key)?;
            let ed_sig = signatures
                .ed25519_sig
                .ok_or(QuasarError::MissingEd25519Signature)?;
            env.crypto()
                .ed25519_verify(&ed_pk, &signature_payload.to_bytes().into(), &ed_sig);
        }

        // 3. Recover WOTS+ leaf public key hash from signature and verify Merkle proof.
        let payload_bytes: BytesN<32> = signature_payload.into();
        let leaf_hash = recover_wots_leaf_hash(
            &env,
            &payload_bytes,
            &signatures.wots_sig,
            &config.pub_seed,
            signatures.leaf_index,
        )
        .ok_or(QuasarError::InvalidWotsSignature)?;

        if !verify_merkle_proof(
            &env,
            &leaf_hash,
            signatures.leaf_index,
            &signatures.merkle_proof,
            config.tree_height,
            &config.merkle_root,
        ) {
            return Err(QuasarError::InvalidMerkleProof);
        }

        // 4. Permanently mark leaf as spent so it can never be replayed.
        env.storage().persistent().set(&leaf_key, &true);
        env.storage().persistent().extend_ttl(
            &leaf_key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );
        let used_count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::UsedCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::UsedCount, &(used_count + 1));
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        Ok(())
    }
}
