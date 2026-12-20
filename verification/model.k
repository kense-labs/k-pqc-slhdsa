import std;
import pqc_slhdsa from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    for pid in 0..5 {
        let valid_p = pid >= 1 && pid <= 3;
        for leaf in 0..4 {
            for tamper in 0..4 {
                let res = pqc_slhdsa::hash_sign_verify(pid, 0x1001 + (leaf as u64), 0x9009 + (pid as u64), leaf, 0x424200 + (idx as u64), tamper);
                let exp = valid_p && tamper == 0;
                let post = if exp {
                    res.rc == 0 && res.pk_root == res.computed_root && res.n_bytes > 0
                } else if !valid_p {
                    res.rc == 1 && res.pk_root == 0
                } else {
                    res.rc == 3 && res.pk_root != res.computed_root
                };
                law(idx, exp, res.ok, post);
                idx += 1;
            }
        }
    }
}
