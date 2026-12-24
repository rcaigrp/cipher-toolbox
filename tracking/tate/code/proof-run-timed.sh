#!/bin/sh
# Tate's harness: is a CBMC proof failing, or is it just out of time?
#
#   code/proof-run-timed.sh <name> [len] [cap-seconds] [cap-kb]
#
# The project's own runner (testing/proofs/cbmc/run.sh) walks a proof's
# LEN= range until one length fails or the whole range is done. When a
# proof is slow, the CI log and the issue thread do not say which of the
# two happened: the log names the length that was last started, and a
# 60-minute cap looks exactly like a real failure from the outside. This
# runs one length with `time`, streams the runner's output, and reports
# the exit status:
#
#   124  -> the cap killed it: TIMEOUT, not a failed proof
#   0    -> VERIFIED at that length
#   else -> the runner's own verdict at that length (a real failure, or
#           CBMC's "assertion failed" / out-of-memory message)
#
# Defaults: the first length in the proof's LEN= range, CI's 60-minute
# cap and 14 GB memory cap, so the numbers are comparable to CI's.
set -eu

name=${1:-}
[ -n "$name" ] || {
	printf 'usage: %s <proof> [len] [cap-seconds] [cap-kb]\n' "$0" >&2
	exit 2
}

cd "$(git rev-parse --show-toplevel)"
proofs=testing/proofs/cbmc

# The first length the proof asks for, read the way run.sh reads it.
if [ -z "${2:-}" ]; then
	spec=$(sed -n "s/^[[:space:]]*$name[[:space:]].*LEN=\([^ ]*\).*/\1/p" \
		"$proofs"/*.c 2>/dev/null | head -n 1)
	[ -n "$spec" ] ||
		spec=$(grep -h "^$name " "$proofs"/*.opts 2>/dev/null | head -n 1 |
			sed -n 's/.*LEN=\([^ ]*\).*/\1/p')
	[ -n "$spec" ] || spec=-
fi
len=${2:-${spec%%[-,]*}}

cap=${3:-3600}
memory_kb=${4:-14000000}

log="build/timed-$name$len.log"
mkdir -p build

printf 'running %s -DLEN=%s under %ss / %s kB\n' \
	"$name" "$len" "$cap" "$memory_kb"
printf 'log: %s\n\n' "$log"

start=$(date +%s)
set +e
(
	ulimit -v "$memory_kb"
	timeout "$cap"s \
	"testing/proofs/cbmc/run.sh" -v "$name" LEN="$len" </dev/null
) >"$log" 2>&1
status=$?
end=$(date +%s)
set -e

case $status in
0) verdict=VERIFIED ;;
124) verdict="TIMEOUT at ${cap}s -- not a proof failure" ;;
137) verdict="KILLED (memory cap?) -- not a proof failure" ;;
*) verdict="exit $status -- read $log" ;;
esac

printf '%-20s -DLEN=%-4s %5ss  %s\n' "$verdict" "$len" \
	"$((end - start))s" ""
tail -n 12 "$log"