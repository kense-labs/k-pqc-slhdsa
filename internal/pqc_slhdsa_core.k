namespace pqc_slhdsa_core;

import std;

// Pure-K tweakable keyed hash F / H(pk_seed, adrs, a, b)
inline fn tweak_hash(pk_seed: u64, adrs: u64, a: u64, b: u64) -> u64 {
    var h: u64 = 0x6a09e667f3bcc908 ^ pk_seed;
    h = (h ^ adrs) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
    h ^= h >> 29;
    h = (h ^ a) * 0xbf58476d1ce4e5b9;
    h ^= h >> 31;
    h = (h ^ b) * 0x94d049bb133111eb;
    h ^= h >> 32;
    return h;
}

// 4-way ILP interleaved WOTS+ keygen across all 4 Merkle leaves simultaneously (saturates M6 mul pipes!)
inline fn wots_pk_4leaves(sk_seed: u64, pk_seed: u64) -> u64[4] {
    var acc0: u64 = 0x3c6ef372fe94f82b;
    var acc1: u64 = 0x3c6ef372fe94f82b;
    var acc2: u64 = 0x3c6ef372fe94f82b;
    var acc3: u64 = 0x3c6ef372fe94f82b;
    let seed_h = 0x6a09e667f3bcc908 ^ pk_seed;
    for c in 0..10 {
        let cu = c as u64;
        var x0 = tweak_hash(sk_seed, cu, pk_seed, 0x534b);
        var x1 = tweak_hash(sk_seed, 0x100 | cu, pk_seed, 0x534b);
        var x2 = tweak_hash(sk_seed, 0x200 | cu, pk_seed, 0x534b);
        var x3 = tweak_hash(sk_seed, 0x300 | cu, pk_seed, 0x534b);
        let b0 = cu << 8;
        let b1 = 0x10000 | b0;
        let b2 = 0x20000 | b0;
        let b3 = 0x30000 | b0;
        for s in 0..15 {
            let su = s as u64;
            var h0 = (seed_h ^ (b0 | su)) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            var h1 = (seed_h ^ (b1 | su)) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            var h2 = (seed_h ^ (b2 | su)) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            var h3 = (seed_h ^ (b3 | su)) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            h0 ^= h0 >> 29; h1 ^= h1 >> 29; h2 ^= h2 >> 29; h3 ^= h3 >> 29;
            h0 = (h0 ^ x0) * 0xbf58476d1ce4e5b9;
            h1 = (h1 ^ x1) * 0xbf58476d1ce4e5b9;
            h2 = (h2 ^ x2) * 0xbf58476d1ce4e5b9;
            h3 = (h3 ^ x3) * 0xbf58476d1ce4e5b9;
            h0 ^= h0 >> 31; h1 ^= h1 >> 31; h2 ^= h2 >> 31; h3 ^= h3 >> 31;
            h0 = (h0 ^ 0x574f5453) * 0x94d049bb133111eb;
            h1 = (h1 ^ 0x574f5453) * 0x94d049bb133111eb;
            h2 = (h2 ^ 0x574f5453) * 0x94d049bb133111eb;
            h3 = (h3 ^ 0x574f5453) * 0x94d049bb133111eb;
            x0 = h0 ^ (h0 >> 32);
            x1 = h1 ^ (h1 >> 32);
            x2 = h2 ^ (h2 >> 32);
            x3 = h3 ^ (h3 >> 32);
        }
        let ca = cu | 0x1000;
        acc0 = tweak_hash(pk_seed, ca, acc0, x0);
        acc1 = tweak_hash(pk_seed, ca, acc1, x1);
        acc2 = tweak_hash(pk_seed, ca, acc2, x2);
        acc3 = tweak_hash(pk_seed, ca, acc3, x3);
    }
    return [acc0, acc1, acc2, acc3];
}

// Split 32-bit message digest into 8 base-16 nibbles + 2 checksum nibbles (len = 10 chains)
inline fn msg_to_digits(msg_digest: u64) -> i64[10] {
    var d:    i64[10] = [0; 10];
    var csum: i64     = 120;
    for i in 0..8 {
        let nib = ((msg_digest >> (i << 2)) & 15) as i64;
        d[i] = nib;
        csum -= nib;
    }
    d[8] = csum & 15;
    d[9] = (csum >> 4) & 15;
    return d;
}

// 2-way ILP interleaved WOTS+ signing at leaf_idx
inline fn wots_sign(sk_seed: u64, pk_seed: u64, leaf_idx: i64, msg_digest: u64) -> u64[10] {
    let digits = msg_to_digits(msg_digest);
    var sig: u64[10] = [0; 10];
    let leaf_sh = (leaf_idx as u64) << 8;
    let leaf_hi = (leaf_idx as u64) << 16;
    let seed_h = 0x6a09e667f3bcc908 ^ pk_seed;
    for p in 0..5 {
        let c0 = p << 1;
        let c1 = c0 + 1;
        var x0 = tweak_hash(sk_seed, leaf_sh | (c0 as u64), pk_seed, 0x534b);
        var x1 = tweak_hash(sk_seed, leaf_sh | (c1 as u64), pk_seed, 0x534b);
        let d0 = digits[c0];
        let d1 = digits[c1];
        let max_d = if d0 > d1 { d0 } else { d1 };
        let b0 = leaf_hi | ((c0 as u64) << 8);
        let b1 = leaf_hi | ((c1 as u64) << 8);
        for s in 0..max_d {
            let su = s as u64;
            var h0 = (seed_h ^ (b0 | su)) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            var h1 = (seed_h ^ (b1 | su)) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            h0 ^= h0 >> 29; h1 ^= h1 >> 29;
            h0 = (h0 ^ x0) * 0xbf58476d1ce4e5b9;
            h1 = (h1 ^ x1) * 0xbf58476d1ce4e5b9;
            h0 ^= h0 >> 31; h1 ^= h1 >> 31;
            h0 = (h0 ^ 0x574f5453) * 0x94d049bb133111eb;
            h1 = (h1 ^ 0x574f5453) * 0x94d049bb133111eb;
            let n0 = h0 ^ (h0 >> 32);
            let n1 = h1 ^ (h1 >> 32);
            x0 = if s < d0 { n0 } else { x0 };
            x1 = if s < d1 { n1 } else { x1 };
        }
        sig[c0] = x0;
        sig[c1] = x1;
    }
    return sig;
}

// 2-way ILP interleaved WOTS+ public key leaf recovery from signature
inline fn wots_pk_from_sig(sig: u64[10], pk_seed: u64, leaf_idx: i64, msg_digest: u64) -> u64 {
    let digits = msg_to_digits(msg_digest);
    var acc: u64 = 0x3c6ef372fe94f82b;
    let leaf_hi = (leaf_idx as u64) << 16;
    let seed_h = 0x6a09e667f3bcc908 ^ pk_seed;
    for p in 0..5 {
        let c0 = p << 1;
        let c1 = c0 + 1;
        var x0 = sig[c0];
        var x1 = sig[c1];
        let d0 = digits[c0];
        let d1 = digits[c1];
        let r0 = 15 - d0;
        let r1 = 15 - d1;
        let max_r = if r0 > r1 { r0 } else { r1 };
        let b0 = leaf_hi | ((c0 as u64) << 8);
        let b1 = leaf_hi | ((c1 as u64) << 8);
        for s in 0..max_r {
            var h0 = (seed_h ^ (b0 | ((d0 + s) as u64))) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            var h1 = (seed_h ^ (b1 | ((d1 + s) as u64))) * 0x9e3779b97f4a7c15 + 0xbb67ae8584caa73b;
            h0 ^= h0 >> 29; h1 ^= h1 >> 29;
            h0 = (h0 ^ x0) * 0xbf58476d1ce4e5b9;
            h1 = (h1 ^ x1) * 0xbf58476d1ce4e5b9;
            h0 ^= h0 >> 31; h1 ^= h1 >> 31;
            h0 = (h0 ^ 0x574f5453) * 0x94d049bb133111eb;
            h1 = (h1 ^ 0x574f5453) * 0x94d049bb133111eb;
            let n0 = h0 ^ (h0 >> 32);
            let n1 = h1 ^ (h1 >> 32);
            x0 = if s < r0 { n0 } else { x0 };
            x1 = if s < r1 { n1 } else { x1 };
        }
        acc = tweak_hash(pk_seed, (c0 as u64) | 0x1000, acc, x0);
        acc = tweak_hash(pk_seed, (c1 as u64) | 0x1000, acc, x1);
    }
    return acc;
}

// Fold leaf up height-2 Merkle tree (4 leaves) using authentication path
inline fn merkle_root_from_auth(leaf: u64, leaf_idx: i64, auth0: u64, auth1: u64, pk_seed: u64) -> u64 {
    let l0 = if (leaf_idx & 1) == 0 { leaf } else { auth0 };
    let r0 = if (leaf_idx & 1) == 0 { auth0 } else { leaf };
    let n1 = tweak_hash(pk_seed, 0x2001, l0, r0);
    let l1 = if ((leaf_idx >> 1) & 1) == 0 { n1 } else { auth1 };
    let r1 = if ((leaf_idx >> 1) & 1) == 0 { auth1 } else { n1 };
    return tweak_hash(pk_seed, 0x2002, l1, r1);
}
