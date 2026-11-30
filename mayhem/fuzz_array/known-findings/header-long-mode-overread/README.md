# Stack/heap overread in zfp::codec::zfp_base::header(const void*, size_t) (upstream HEAD e36d8d6)

`crash-header` = magic `zfp\x05`, valid 1D metadata, and a 12-bit short mode of `0xfff`, which
tells `zfp_read_header` that a 64-bit long mode follows.

`include/zfp/internal/codec/zfpheader.hpp` copies the 12-byte (96-bit) header into its member
`buffer` (2 x 64-bit words = 16 bytes) and calls `zfp_read_header(..., ZFP_HEADER_FULL)` on it.
For a long mode that reads 52 more bits (up to `ZFP_HEADER_MAX_BITS` = 148 bits = 19 bytes), so
`stream_read_word` reads the third word past the end of `buffer` — before the constructor gets
to reject the non-short header ("zfp deserialization supports only short headers").

ASan: `stack-buffer-overflow ... stream_read_word include/zfp/bitstream.inl:151` from
`zfp_read_header src/zfp.c:1374` from `zfpheader.hpp:71`. Reproduce with
`/mayhem/fuzz_array-standalone mayhem/fuzz_array/known-findings/header-long-mode-overread/crash-header`.
