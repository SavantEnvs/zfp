# Float-cast overflow on tiny *normal* floats (upstream HEAD e36d8d6)

`f1_tiny_rate16` = four finite, normal 1D floats `{2^-100, 2^-101, -2^-100, 0}` compressed at
fixed rate 16. `zfp_compress` → `encode_block_float_1` → `fwd_cast_float`:
`src/template/encodef.c:57: runtime error: inf is outside the range of representable values of type 'int'`.

This is the same function as `subnormal-double-overflow`, but no subnormal is involved:
`quantize(1, emax)` computes `ldexpf(1, 30 - emax)`, which exceeds `FLT_MAX` (2^128) for any float
block whose largest magnitude is below about 2^-97. The scale becomes `inf`, `inf * 0` is NaN, and
the cast to `int` is undefined behavior. The FAQ (Q6) says lossy modes support all finite values.
Reproduce with
`/mayhem/fuzz_roundtrip-standalone mayhem/fuzz_roundtrip/known-findings/tiny-normal-float-overflow/f1_tiny_rate16`.
