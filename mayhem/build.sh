#!/usr/bin/env bash
#
# mayhem/build.sh — build zfp's fuzz harnesses (sanitized libzfp + 4 libFuzzer targets and their
# -standalone reproducers) and, separately, upstream's own test program + CLI with normal flags
# for mayhem/test.sh. Re-runnable and offline: zfp has no dependencies besides libm.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Upstream's own build with its NORMAL flags (Config: -O3 -std=c99/-std=c++98): lib/libzfp.a,
#    bin/zfp (CLI) and bin/testzfp (the regression suite test.sh runs). This is what the top-level
#    `make all` does, one directory at a time: its `clean $(LIBRARY)` goals race under -j.
MK=(CC="$CC" CXX="$CXX" BUILD_EXAMPLES=0 BUILD_CFP=0 BUILD_ZFORP=0 BUILD_UTILITIES=1 BUILD_TESTING=1
    LDFLAGS="$COVERAGE_FLAGS" OPTFLAGS="-O3 $COVERAGE_FLAGS")
for d in src utils tests; do make -C "$d" "${MK[@]}" clean; done
make -C src -j"$MAYHEM_JOBS" "${MK[@]}" static
make -C utils -j"$MAYHEM_JOBS" "${MK[@]}" all
make -C tests -j"$MAYHEM_JOBS" "${MK[@]}" all

# 2) libzfp again, instrumented, out of tree under build/fuzz (gitignored by upstream's `build`).
OUT=build/fuzz
mkdir -p "$OUT/obj"
# -fsanitize=fuzzer-no-link: SanCov edges in the library itself (not only the harness TU), always,
# even with an empty SANITIZER_FLAGS — otherwise Mayhem records 0 edges for the zfp code.
COV="-fsanitize=fuzzer-no-link"
CFLAGS_FUZZ="-O1 -std=c99 $SANITIZER_FLAGS $COV $DEBUG_FLAGS -Iinclude"
objs=()
for c in src/*.c; do
  o="$OUT/obj/$(basename "${c%.c}").o"
  "$CC" $CFLAGS_FUZZ -c "$c" -o "$o" &
  objs+=("$o")
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
wait
rm -f "$OUT/libzfp.a"
ar rc "$OUT/libzfp.a" "${objs[@]}"

# LeakSanitizer off at build time (leaks are not the bug class fuzzed here).
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 3) Harnesses: libFuzzer binary + -standalone reproducer each, at /mayhem/<name>.
for h in fuzz_decompress fuzz_roundtrip fuzz_decompress_strided; do
  "$CC" $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 -std=c99 -Iinclude -c "mayhem/$h.c" -o "$OUT/$h.o"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/lsan_off.o" \
      "$OUT/libzfp.a" -lm -o "$SRC/$h"
  "$CXX" $SANITIZER_FLAGS $COV $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$h.o" "$OUT/lsan_off.o" \
      "$OUT/libzfp.a" -lm -o "$SRC/$h-standalone"
done
h=fuzz_array
"$CXX" $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 -Iinclude -c "mayhem/$h.cpp" -o "$OUT/$h.o"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/lsan_off.o" \
    "$OUT/libzfp.a" -lm -o "$SRC/$h"
"$CXX" $SANITIZER_FLAGS $COV $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$h.o" "$OUT/lsan_off.o" \
    "$OUT/libzfp.a" -lm -o "$SRC/$h-standalone"
