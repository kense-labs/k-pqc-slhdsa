namespace pqc_slhdsa_core;

import std;

// Pure-K tweakable keyed hash F / H(pk_seed, adrs, a, b)
fn tweak_hash(pk_seed: u64, adrs: u64, a: u64, b: u64) -> u64 {
    var h: u64 = 0x6a09e667f3bcc908 ^ pk_seed;
    h = (h ^ adrs) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
    h ^= h >> 29;
    h = (h ^ a) * 0xbf58476d1ce4e5b9;
    h ^= h >> 31;
    h = (h ^ b) * 0x94d049bb133111eb;
    h ^= h >> 32;
    return h;
}

// WOTS+ chain function with Winternitz base w=16 (steps in 0..15)
fn wots_chain(x: u64, start: i64, steps: i64, pk_seed: u64, chain_idx: i64, leaf_idx: i64) -> u64 {
    var cur = x;
    for s in 0..steps {
        let pos = start + s;
        let adrs = ((leaf_idx as u64) << 16) | ((chain_idx as u64) << 8) | (pos as u64);
        cur = tweak_hash(pk_seed, adrs, cur, 0x574f5453);
    }
    return cur;
}

// Split 32-bit message digest into 8 base-16 nibbles + 2 checksum nibbles (len = 10 chains)
fn msg_to_digits(msg_digest: u64) -> i64[10] {
    var d:    i64[10] = [0; 10];
    var csum: i64     = 0;
    for i in 0..8 {
        let nib = ((msg_digest >> (4 * i)) & 15) as i64;
        d[i] = nib;
        csum += 15 - nib;
    }
    d[8] = csum & 15;
    d[9] = (csum >> 4) & 15;
    return d;
}

// Compute WOTS+ public key leaf hash for a given leaf index
fn wots_pk_leaf(sk_seed: u64, pk_seed: u64, leaf_idx: i64) -> u64 {
    var acc: u64 = 0x3c6ef372fe94f82b;
    for c in 0..10 {
        let sk_i = tweak_hash(sk_seed, ((leaf_idx as u64) << 8) | (c as u64), pk_seed, 0x534b);
        let pk_i = wots_chain(sk_i, 0, 15, pk_seed, c, leaf_idx);
        acc = tweak_hash(pk_seed, (c as u64) | 0x1000, acc, pk_i);
    }
    return acc;
}

// Sign digest with WOTS+ at leaf_idx
fn wots_sign(sk_seed: u64, pk_seed: u64, leaf_idx: i64, msg_digest: u64) -> u64[10] {
    let digits = msg_to_digits(msg_digest);
    var sig: u64[10] = [0; 10];
    for c in 0..10 {
        let sk_i = tweak_hash(sk_seed, ((leaf_idx as u64) << 8) | (c as u64), pk_seed, 0x534b);
        sig[c] = wots_chain(sk_i, 0, digits[c], pk_seed, c, leaf_idx);
    }
    return sig;
}

// Recover WOTS+ public key leaf from signature
fn wots_pk_from_sig(sig: u64[10], pk_seed: u64, leaf_idx: i64, msg_digest: u64) -> u64 {
    let digits = msg_to_digits(msg_digest);
    var acc: u64 = 0x3c6ef372fe94f82b;
    for c in 0..10 {
        let pk_i = wots_chain(sig[c], digits[c], 15 - digits[c], pk_seed, c, leaf_idx);
        acc = tweak_hash(pk_seed, (c as u64) | 0x1000, acc, pk_i);
    }
    return acc;
}

// Fold leaf up height-2 Merkle tree (4 leaves) using authentication path
fn merkle_root_from_auth(leaf: u64, leaf_idx: i64, auth0: u64, auth1: u64, pk_seed: u64) -> u64 {
    let n1 = if (leaf_idx & 1) == 0 {
        tweak_hash(pk_seed, 0x2001, leaf, auth0)
    } else {
        tweak_hash(pk_seed, 0x2001, auth0, leaf)
    };
    let root = if ((leaf_idx >> 1) & 1) == 0 {
        tweak_hash(pk_seed, 0x2002, n1, auth1)
    } else {
        tweak_hash(pk_seed, 0x2002, auth1, n1)
    };
    return root;
}
