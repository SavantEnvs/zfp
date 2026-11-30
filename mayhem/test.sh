#!/usr/bin/env bash
#
# mayhem/test.sh — RUN zfp's own regression suite (bin/testzfp, built by mayhem/build.sh with the
# project's normal flags) plus known-answer round trips through the zfp CLI (bin/zfp). exit 0 = pass.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}


TESTZFP="$SRC/bin/testzfp"
ZFP="$SRC/bin/zfp"
for b in "$TESTZFP" "$ZFP"; do
  [ -x "$b" ] || { echo "missing $b — run mayhem/build.sh first" >&2; emit_ctrf "zfp-testzfp" 0 1 0; exit 1; }
done

passed=0 failed=0
ok()   { passed=$((passed + 1)); echo "PASS $1"; }
fail() { failed=$((failed + 1)); echo "FAIL $1"; }

# 1) upstream's testzfp: every check prints a line ending in OK or FAIL, then "all tests passed".
out="$("$TESTZFP" 2>&1)"; rc=$?
echo "$out"
p=$(printf '%s\n' "$out" | grep -cE '[[:space:]]OK[[:space:]]*$' || true)
f=$(printf '%s\n' "$out" | grep -cE '[[:space:]]FAIL[[:space:]]*$' || true)
passed=$((passed + p)); failed=$((failed + f))
# testzfp runs well over 100 checks; too few OK lines or no summary means the suite did not run.
if [ "$rc" -eq 0 ] && [ "$p" -ge 100 ] && printf '%s\n' "$out" | grep -q '^all tests passed'; then
  ok "testzfp summary ($p checks)"
else
  fail "testzfp summary (rc=$rc, $p OK, $f FAIL)"
fi

# 2) CLI known answers on a deterministic input.
tmp="$(mktemp -d "${TMPDIR:-/tmp}/zfp-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp" <<'PY'
import math, struct, sys
d = sys.argv[1]
open(d + "/f.raw", "wb").write(b"".join(struct.pack("<f", math.sin(0.05 * i) * 100) for i in range(4096)))
open(d + "/d.raw", "wb").write(b"".join(struct.pack("<d", math.cos(0.01 * i) * 1e-3 + 1e-300 * i) for i in range(1024)))
PY

# reversible mode is lossless: decompressed bytes must equal the input
"$ZFP" -q -f -3 16 16 16 -R -h -i "$tmp/f.raw" -z "$tmp/f.zfp" -o "$tmp/f.out" \
  && cmp -s "$tmp/f.raw" "$tmp/f.out" && ok "reversible float 3D round trip is bit-exact" \
  || fail "reversible float 3D round trip is bit-exact"
"$ZFP" -q -d -1 1024 -R -h -i "$tmp/d.raw" -z "$tmp/d.zfp" -o "$tmp/d.out" \
  && cmp -s "$tmp/d.raw" "$tmp/d.out" && ok "reversible double 1D round trip is bit-exact" \
  || fail "reversible double 1D round trip is bit-exact"

# fixed rate 8 bits/value on 4096 floats: 12-byte header + 4096 bytes of blocks, word-aligned = 4112
"$ZFP" -q -f -3 16 16 16 -r 8 -h -i "$tmp/f.raw" -z "$tmp/r8.zfp" \
  && [ "$(stat -c %s "$tmp/r8.zfp")" -eq 4112 ] && ok "fixed-rate 8 compressed size is 4112 bytes" \
  || fail "fixed-rate 8 compressed size is 4112 bytes (got $(stat -c %s "$tmp/r8.zfp" 2>/dev/null))"

# fixed accuracy: header-driven decompression stays within the tolerance
"$ZFP" -q -f -3 16 16 16 -a 0.01 -h -i "$tmp/f.raw" -z "$tmp/a.zfp" \
  && "$ZFP" -q -h -z "$tmp/a.zfp" -o "$tmp/a.out" \
  && python3 - "$tmp/f.raw" "$tmp/a.out" <<'PY' && ok "fixed-accuracy 0.01 error bound holds" || fail "fixed-accuracy 0.01 error bound holds"
import struct, sys
a = open(sys.argv[1], "rb").read(); b = open(sys.argv[2], "rb").read()
assert len(a) == len(b) == 4 * 4096, (len(a), len(b))
x = struct.unpack("<4096f", a); y = struct.unpack("<4096f", b)
err = max(abs(p - q) for p, q in zip(x, y))
assert 0 < err <= 0.01, err
PY

emit_ctrf "zfp-testzfp" "$passed" "$failed" 0
