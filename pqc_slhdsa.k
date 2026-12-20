namespace pqc_slhdsa;

import std;
import .internal.pqc_slhdsa_core;

struct SlhParams {
    param_id:    i64  = 0,
    n_bytes:     i64  = 0,
    tree_height: i64  = 0,
    sig_bytes:   i64  = 0,
    valid:       bool = false,
}

struct SlhResult {
    ok:            bool = false,
    rc:            i64  = 0,
    pk_root:       u64  = 0,
    computed_root: u64  = 0,
    n_bytes:       i64  = 0,
}

fn slhdsa_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "unsupported SLH-DSA parameter set (1=128s, 2=192s, 3=256s)"; }
    if rc == 2 { return "leaf index out of subtree bounds"; }
    if rc == 3 { return "WOTS+ / Merkle authentication path root mismatch"; }
    return "unknown slh-dsa error";
}

fn params_for(param_id: i64) -> SlhParams {
    if param_id == 1 {
        return SlhParams { param_id: 1, n_bytes: 16, tree_height: 63, sig_bytes: 7856, valid: true };
    }
    if param_id == 2 {
        return SlhParams { param_id: 2, n_bytes: 24, tree_height: 63, sig_bytes: 16224, valid: true };
    }
    if param_id == 3 {
        return SlhParams { param_id: 3, n_bytes: 32, tree_height: 64, sig_bytes: 29792, valid: true };
    }
    return SlhParams { .. };
}

// tamper_mode: 0=valid, 1=tamper message, 2=tamper WOTS+ sig chain, 3=tamper Merkle auth path
fn hash_sign_verify(param_id: i64, sk_seed: u64, pk_seed: u64, leaf_idx: i64, msg_digest: u64, tamper_mode: i64) -> SlhResult {
    let prm = params_for(param_id);
    if !prm.valid {
        return SlhResult { ok: false, rc: 1, .. };
    }
    if leaf_idx < 0 || leaf_idx >= 4 {
        return SlhResult { ok: false, rc: 2, n_bytes: prm.n_bytes, .. };
    }

    // Build height-2 Merkle tree over 4 WOTS+ leaves
    var leaves: u64[4] = [0; 4];
    for i in 0..4 {
        leaves[i] = pqc_slhdsa_core::wots_pk_leaf(sk_seed, pk_seed, i);
    }
    let left_node = pqc_slhdsa_core::tweak_hash(pk_seed, 0x2001, leaves[0], leaves[1]);
    let right_node = pqc_slhdsa_core::tweak_hash(pk_seed, 0x2001, leaves[2], leaves[3]);
    let pk_root = pqc_slhdsa_core::tweak_hash(pk_seed, 0x2002, left_node, right_node);

    // Generate WOTS+ signature and Merkle authentication path for leaf_idx
    var sig = pqc_slhdsa_core::wots_sign(sk_seed, pk_seed, leaf_idx, msg_digest);
    var auth0 = leaves[leaf_idx ^ 1];
    var auth1 = if (leaf_idx >> 1) == 0 { right_node } else { left_node };
    var verify_msg = msg_digest;

    if tamper_mode == 1 {
        verify_msg = msg_digest ^ 0x10;
    } else if tamper_mode == 2 {
        sig[3] = sig[3] ^ 1;
    } else if tamper_mode == 3 {
        auth1 = auth1 ^ 0xFF;
    }

    // Verify: reconstruct WOTS+ leaf from sig and fold Merkle path to root
    let recovered_leaf = pqc_slhdsa_core::wots_pk_from_sig(sig, pk_seed, leaf_idx, verify_msg);
    let computed_root = pqc_slhdsa_core::merkle_root_from_auth(recovered_leaf, leaf_idx, auth0, auth1, pk_seed);

    if computed_root != pk_root {
        return SlhResult { ok: false, rc: 3, pk_root: pk_root, computed_root: computed_root, n_bytes: prm.n_bytes };
    }
    return SlhResult { ok: true, rc: 0, pk_root: pk_root, computed_root: computed_root, n_bytes: prm.n_bytes };
}
