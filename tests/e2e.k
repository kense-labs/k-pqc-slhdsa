import std;
import pqc_slhdsa from "..";

fn main() {
    // 01. Valid SLH-DSA-128s / 192s / 256s WOTS+ + Merkle authentication path
    let r1 = pqc_slhdsa::hash_sign_verify(1, 0x11223344, 0x55667788, 2, 0xdeadbeef, 0);
    assert(r1.ok && r1.rc == 0 && r1.pk_root == r1.computed_root && r1.n_bytes == 16);
    let r3 = pqc_slhdsa::hash_sign_verify(3, 0xabcdef01, 0x12345678, 3, 0xcafebabe, 0);
    assert(r3.ok && r3.pk_root == r3.computed_root && r3.n_bytes == 32);

    // 02. Tampering message, WOTS chain, or auth path fails verification
    let t1 = pqc_slhdsa::hash_sign_verify(1, 0x11223344, 0x55667788, 2, 0xdeadbeef, 1);
    assert(!t1.ok && t1.rc == 3 && t1.computed_root != t1.pk_root);
    let t2 = pqc_slhdsa::hash_sign_verify(1, 0x11223344, 0x55667788, 2, 0xdeadbeef, 2);
    assert(!t2.ok && t2.rc == 3);
    let t3 = pqc_slhdsa::hash_sign_verify(1, 0x11223344, 0x55667788, 2, 0xdeadbeef, 3);
    assert(!t3.ok && t3.rc == 3);
    assert(pqc_slhdsa::slhdsa_diagnostic(t3.rc) == "WOTS+ / Merkle authentication path root mismatch");

    // 03. Invalid parameter set and out-of-bounds leaf index
    let bad_p = pqc_slhdsa::hash_sign_verify(9, 1, 2, 0, 3, 0);
    assert(!bad_p.ok && bad_p.rc == 1);
    let bad_l = pqc_slhdsa::hash_sign_verify(2, 1, 2, 4, 3, 0);
    assert(!bad_l.ok && bad_l.rc == 2);
    assert(pqc_slhdsa::slhdsa_diagnostic(99) == "unknown slh-dsa error");
    print("E2E OK");
}
