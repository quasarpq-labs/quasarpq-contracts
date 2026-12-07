use soroban_sdk::{Bytes, BytesN, Env};

pub const WOTS_W: u8 = 16;
pub const WOTS_N: usize = 32;
pub const WOTS_LEN1: usize = 64;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 67
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * WOTS_N; // 2144

/// Compute one domain-separated SHA-256 chaining step:
/// SHA256("QPQ1" || pub_seed(32) || leaf_idx(4 BE) || chain_idx(1) || step_idx(1) || val(32))
pub fn chain_step(
    env: &Env,
    pub_seed: &BytesN<32>,
    leaf_idx: u32,
    chain_idx: u8,
    step_idx: u8,
    val: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 74];
    buf[0..4].copy_from_slice(b"QPQ1");
    buf[4..36].copy_from_slice(&pub_seed.to_array());
    buf[36..40].copy_from_slice(&leaf_idx.to_be_bytes());
    buf[40] = chain_idx;
    buf[41] = step_idx;
    buf[42..74].copy_from_slice(val);

    let bytes = Bytes::from_slice(env, &buf);
    env.crypto().sha256(&bytes).to_array()
}

/// Convert a 32-byte message hash into 67 base-16 digits (64 message nibbles + 3 checksum nibbles).
pub fn message_to_digits(msg_hash: &[u8; 32]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut checksum: u32 = 0;

    for i in 0..32 {
        let byte = msg_hash[i];
        let hi = (byte >> 4) & 0x0f;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        checksum += (15 - hi as u32) + (15 - lo as u32);
    }

    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}

/// Recover the 32-byte WOTS+ leaf public key hash from a message hash and 2,144-byte signature.
/// Returns `None` if the signature length is not `WOTS_SIG_BYTES`.
pub fn recover_wots_leaf_hash(
    env: &Env,
    msg_hash: &BytesN<32>,
    sig: &Bytes,
    pub_seed: &BytesN<32>,
    leaf_idx: u32,
) -> Option<BytesN<32>> {
    if sig.len() as usize != WOTS_SIG_BYTES {
        return None;
    }

    let msg_arr = msg_hash.to_array();
    let digits = message_to_digits(&msg_arr);

    let mut sig_arr = [0u8; WOTS_SIG_BYTES];
    sig.copy_into_slice(&mut sig_arr);

    // Preimage for leaf_pk_hash: "QPQ_PK"(6) || 67 * 32(2144) = 2150 bytes
    let mut pk_buf = [0u8; 6 + WOTS_SIG_BYTES];
    pk_buf[0..6].copy_from_slice(b"QPQ_PK");

    for chain_idx in 0..WOTS_LEN {
        let d = digits[chain_idx];
        let start = chain_idx * WOTS_N;
        let mut cur = [0u8; 32];
        cur.copy_from_slice(&sig_arr[start..start + WOTS_N]);

        for step in d..(WOTS_W - 1) {
            cur = chain_step(env, pub_seed, leaf_idx, chain_idx as u8, step, &cur);
        }

        let out_start = 6 + start;
        pk_buf[out_start..out_start + WOTS_N].copy_from_slice(&cur);
    }

    let pk_bytes = Bytes::from_slice(env, &pk_buf);
    Some(env.crypto().sha256(&pk_bytes).into())
}
