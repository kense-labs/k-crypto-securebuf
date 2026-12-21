namespace crypto_securebuf_core;

import std;

inline fn wipe_slice(data: u8[64]&) {
    for i in 64 {
        data[i] = 0;
    }
}

inline fn is_all_zero(data: u8[64]&) -> bool {
    var acc: u8 = 0;
    for i in 64 {
        acc |= data[i];
    }
    return acc == 0;
}
