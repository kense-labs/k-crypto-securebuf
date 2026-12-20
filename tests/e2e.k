import std;
import crypto_securebuf from "..";

fn main() {
    var sb = crypto_securebuf::SecureBuf { .. };
    assert(crypto_securebuf::lease_buffer(sb, 8) == 0 && sb.leased);
    assert(crypto_securebuf::write_secret(sb, "KEY12345") == 0);
    assert(!crypto_securebuf::verify_zeroed(sb));

    // Release zeroes all 64 bytes and blocks further writes
    assert(crypto_securebuf::release_and_wipe(sb) == 0 && sb.wiped && !sb.leased);
    assert(crypto_securebuf::verify_zeroed(sb));

    let rc_u = crypto_securebuf::write_secret(sb, "KEY12345");
    assert(rc_u == 3 && crypto_securebuf::securebuf_diagnostic(rc_u) == "buffer_not_active_or_wiped");
    assert(crypto_securebuf::verify_zeroed(sb));

    // Invalid lease size, double release, double lease, mismatched write size
    assert(crypto_securebuf::lease_buffer(sb, 0) == 1);
    assert(crypto_securebuf::release_and_wipe(sb) == 3);
    assert(crypto_securebuf::lease_buffer(sb, 8) == 0);
    assert(crypto_securebuf::lease_buffer(sb, 8) == 2);
    assert(crypto_securebuf::write_secret(sb, "short") == 1);
    print("E2E OK");
}
