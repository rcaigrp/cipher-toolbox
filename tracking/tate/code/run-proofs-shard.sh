#!/bin/sh
# Tate's runner for one shard of shirudo's CBMC proofs, so that a
# contributor can tell which proofs still fail on main.
#
# It uses the project's own script (.github/scripts/proofs.sh), the
# project's own shard split, and the project's own caps (14 GB / 60 min
# per proof, the numbers .github/scripts/proofs.sh uses). Each proof runs
# in its own subshell under `timeout`, so one proof that runs away or
# hangs costs one proof instead of the shard, and the per-proof log stays
# for reading.
#
#   code/run-proofs-shard.sh <k> <n> [proof ...]   # default: shard 1 of 8
#
# One line per proof goes to build/proofs-shard.log; the per-proof CBMC
# output goes to build/proofs-<name>.log.
#
# Needs the pinned CBMC installed first:
#   .github/scripts/proofs.sh install-cbmc
#   .github/scripts/proofs.sh install-headers   (Ubuntu/Debian)
set -eu

cd "$(git rev-parse --show-toplevel)"
k=${1:-1}
n=${2:-8}
memory_kb=${MEMORY_KB:-14000000}
minutes=${MINUTES:-60}

list=build/proofs-shard-$k-of-$n.txt
mkdir -p build
sh .github/scripts/proofs.sh list "$k" "$n" >"$list"
if [ "$#" -gt 2 ]; then
	shift 2
	printf '%s\n' "$@" >"$list"
fi

log=build/proofs-shard.log
: >"$log"
export PATH=$PWD/build/cbmc/usr/bin:$PATH

while read -r name; do
	[ -n "$name" ] || continue
	start=$(date +%s)
	if (
		ulimit -v "$memory_kb"
		timeout "$((minutes * 60))s" \
			testing/proofs/cbmc/run.sh "$name"
	) >"build/proofs-$name.log" 2>&1; then
		printf 'ok       %-32s %4ss\n' "$name" \
			"$(( $(date +%s) - start ))" | tee -a "$log"
	else
		rc=$?
		printf 'FAIL(%s) %-24s %4ss\n' "$rc" "$name" \
			"$(( $(date +%s) - start ))" | tee -a "$log"
		grep -E 'FAILURE|ERROR|error:|no body for function|[Oo]ut of memory' \
			"build/proofs-$name.log" | head -5 | sed 's/^/        /' \
			>>"$log" || :
	fi
done <"$list"

printf '\n--- shard %s of %s: %s ok, %s failed ---\n' \
	"$k" "$n" \
	"$(grep -c '^ok' "$log" || true)" \
	"$(grep -c '^FAIL' "$log" || true)"
grep -E '^FAIL' "$log" || printf 'no failures\n'