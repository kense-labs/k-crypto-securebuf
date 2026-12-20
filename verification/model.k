import std;
import crypto_securebuf from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    for sz_i in 4 {
        for do_lease in 2 {
            for do_release in 2 {
                for write_match in 2 {
                    let sz = if sz_i == 0 { 0 } else if sz_i == 1 { 4 } else if sz_i == 2 { 64 } else { 65 };
                    var sb = crypto_securebuf::SecureBuf { .. };
                    var leased_ok = false;
                    if do_lease == 1 {
                        leased_ok = crypto_securebuf::lease_buffer(sb, sz) == 0;
                    }
                    if do_release == 1 && leased_ok {
                        assert(crypto_securebuf::release_and_wipe(sb) == 0);
                    }
                    let data = if write_match == 1 && sz == 4 { "ABCD" } else { "XY" };
                    let rc_w = crypto_securebuf::write_secret(sb, data);
                    let expected = do_lease == 1 && sz == 4 && do_release == 0 && write_match == 1;
                    let actual = rc_w == 0;
                    let post = if expected {
                        sb.mem[0] == 65 && sb.leased && !sb.wiped
                    } else {
                        rc_w != 0 && (!sb.wiped || crypto_securebuf::verify_zeroed(sb))
                    };
                    law(idx, expected, actual, post);
                    idx += 1;
                }
            }
        }
    }
}
