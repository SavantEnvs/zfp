# Float-cast overflow re-encoding a block of tiny finite floats (upstream HEAD e36d8d6)

`crash-flush-tiny-float` is a serialized `array4f`. Every decoded value is finite (the harness
checks this before it writes). The last block holds normal floats of magnitude about 2^-100.
`(*a)[n-1] = v[0]` dirties that block, and `flush_cache()` re-encodes it:
`BlockCache4::flush` → `BlockStore4::encode` → `zfp_encode_partial_block_strided_float_4` →
`fwd_cast_float`, `src/template/encodef.c:57: runtime error: -nan is outside the range of
representable values of type 'int'`.

The root cause is the same as `mayhem/fuzz_roundtrip/known-findings/tiny-normal-float-overflow`:
`ldexpf(1, 30 - emax)` overflows to `inf` when `emax < -97`. Reproduce with
`/mayhem/fuzz_array-standalone mayhem/fuzz_array/known-findings/tiny-normal-float-overflow/crash-flush-tiny-float`.
