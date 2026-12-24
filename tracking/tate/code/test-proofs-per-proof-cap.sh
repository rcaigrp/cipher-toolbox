#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Tate's test for a change to .github/scripts/proofs.sh: that the memory
# cap is one proof's alone.
#
#   code/test-proofs-per-proof-cap.sh            # tests src/ as checked out
#
# It runs the project's own .github/scripts/proofs.sh from a throwaway
# work tree in build/, with the pinned CBMC replaced by a stub and the
# runner replaced by a stub too: a proof named in MEMORY_HUNGRY allocates
# until it is refused and then exits without a result (what a real proof
# killed past the shard's cap looks like from proofs.sh's point of view),
# every other proof prints "ok".
#
# The test asserts two things, on whatever proofs.sh is in the tree:
#   1. the memory-hungry proof is reported FAILED ... out of memory;
#   2. a proof that runs AFTER it in the same shard still runs and passes.
# Against the tree with the cap set once for the shard shell (main), (2)
# fails: the shell that runs the rest of the shard is already inside a
# process that hit the cap, and cannot raise it back.
#
# The cap is lowered in the throwaway tree to 1 GB, so the test takes seconds.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
tree=${1:-$here/../src}
tree=$(cd "$tree" && git rev-parse --show-toplevel)
hungry=${MEMORY_HUNGRY:-attest-name-digest}

w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
git clone -q --shared "$tree" "$w/tree"
cd "$w/tree"
git checkout -q --detach HEAD
# The value of the cap does not matter to the behaviour under test, and
# 14 GB takes minutes to walk to, so lower it in this throwaway tree only.
sed -i 's/^PROOF_MEMORY_KB=.*/PROOF_MEMORY_KB=1000000/' .github/scripts/proofs.sh
cap=$(sed -n 's/^PROOF_MEMORY_KB=//p' .github/scripts/proofs.sh)
[ -n "$cap" ] || { printf 'no PROOF_MEMORY_KB in proofs.sh\n' >&2; exit 1; }
printf 'tree %s, cap %s kB\n' "$(git log --oneline -1)" "$cap"

after=attest-ek-name

mkdir -p build/proofs/cbmc build/cbmc/usr/bin

# The runner: the hungry proof grows past the cap and reports nothing.
cat >testing/proofs/cbmc/run.sh <<'EOF'
#!/bin/sh
set -eu
case " $* " in
*" attest-name-digest "*)
	python3 -c '
try:
	while True:
		b = bytearray(16 * 1024 * 1024)
except MemoryError:
	pass
' ; exit 1
	;;
esac
echo "ok"
EOF

# The pinned CBMC, for run.sh's `command -v cbmc` (the stub runner does
# not call it, but the project's script checks the toolchain is there).
cat >build/cbmc/usr/bin/cbmc <<'EOF'
#!/bin/sh
echo "CBMC stub"
EOF
chmod +x testing/proofs/cbmc/run.sh build/cbmc/usr/bin/cbmc
export PATH=$PWD/build/cbmc/usr/bin:$PATH

printf '%s\n' "--- run"
set +e
out=$(sh .github/scripts/proofs.sh run 1 1 2>&1)
rc=$?
set -e
printf '%s\n' "$out" | sed 's/^/    /'
printf '%s\n' "--- exit $rc"

bad=0
printf '%s\n' "$out" | grep -q "^FAILED  $hungry:.*out of memory" || {
	printf 'FAIL: %s was not reported as out of memory\n' "$hungry"; bad=1; }
printf '%s\n' "$out" | grep -q "^ok  *$after$" || {
	printf 'FAIL: %s did not run and pass after %s\n' "$after" "$hungry"
	bad=1; }
if [ "$bad" -eq 0 ]; then
	printf 'PASS: %s carries its own cap, and %s still ran\n' "$hungry" "$after"
fi
exit "$bad"