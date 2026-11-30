# Float-cast overflow on subnormal doubles (upstream HEAD e36d8d6)

`d1_sub_rate` = 13 subnormal doubles compressed at fixed rate 20.5 (1D).
`zfp_compress` → `encode_block_double_1` → `fwd_cast_double`:
`src/template/encodef.c:57: runtime error: inf is outside the range of representable values of type 'long'`.

`exponent_double()` clamps a subnormal block maximum to `1 - EBIAS` (= -1022), so
`quantize(1, emax) = ldexp(1, 62 + 1022)` is `inf`, and `(Int)(inf * x)` is UB. The upstream
comment on that clamp says "may still result in overflow"; the fix for #119 (625691784f) added the
`ZFP_WITH_DAZ` build option, which is off by default. Reproduce with
`/mayhem/fuzz_roundtrip-standalone mayhem/fuzz_roundtrip/known-findings/subnormal-double-overflow/d1_sub_rate`.
