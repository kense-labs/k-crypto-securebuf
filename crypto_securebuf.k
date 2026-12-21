namespace crypto_securebuf;

import std;
import .internal.crypto_securebuf_core;

struct SecureBuf {
    mem:    u8[64] = [0; 64],
    len:    i64    = 0,
    leased: bool   = false,
    wiped:  bool   = false,
}

inline fn securebuf_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "invalid_lease_size"; }
    if rc == 2 { return "already_leased"; }
    return "buffer_not_active_or_wiped";
}

inline fn lease_buffer(buf: SecureBuf&, size: i64) -> i64 {
    if buf.leased {
        return 2;
    }
    if size <= 0 || size > 64 {
        return 1;
    }
    crypto_securebuf_core::wipe_slice(buf.mem);
    buf.len = size;
    buf.leased = true;
    buf.wiped = false;
    return 0;
}

inline fn write_secret(buf: SecureBuf&, src: const u8[:]) -> i64 {
    let inactive = buf.wiped || !buf.leased;
    if inactive {
        return 3;
    }
    if src.len != buf.len {
        return 1;
    }
    for i in src.len {
        buf.mem[(i) & 63] = src[i];
    }
    return 0;
}

inline fn release_and_wipe(buf: SecureBuf&) -> i64 {
    if !buf.leased {
        return 3;
    }
    crypto_securebuf_core::wipe_slice(buf.mem);
    buf.leased = false;
    buf.wiped = true;
    return 0;
}

inline fn verify_zeroed(buf: SecureBuf&) -> bool {
    return crypto_securebuf_core::is_all_zero(buf.mem);
}
