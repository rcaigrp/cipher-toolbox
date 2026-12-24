#!/bin/sh
# Tate's harness: show that .github/scripts/check-spdx.sh does not need
# GNU realpath, and still gets the same answer without it.
#
#   code/check-spdx-no-realpath.sh [repo]
#
# It builds a directory of symlinks to the real PATH's commands, removes
# realpath from it, and runs the check with that directory as the whole
# PATH. Every other tool the script uses (awk, sed, grep, expr, find,
# sort, uniq, mktemp, tr, xargs, git) is still reachable.
#
# Expected on main 5e972709d without the patch in fixes/:
#   exit 127, "realpath: not found"
# Expected with the patch:
#   exit 0, and output identical to the run with a normal PATH.
set -eu

repo=${1:-.}
cd "$repo"
repo=$(git rev-parse --show-toplevel)

bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT

oldIFS=$IFS
IFS=:
for d in $PATH; do
	[ -d "$d" ] || continue
	for f in "$d"/*; do
		b=${f##*/}
		[ -e "$bin/$b" ] || ln -s "$f" "$bin/$b" 2>/dev/null || true
	done
done
IFS=$oldIFS

rm -f "$bin/realpath"

check() { # <label> <logfile> <expected exit> -- rest is the command
	label=$1
	log=$2
	want=$3
	shift 3
	set +e
	"$@" >"$log" 2>&1
	got=$?
	set -e
	if [ "$got" = "$want" ]; then
		printf '%-22s exit=%s (expected %s)\n' "$label" "$got" "$want"
	else
		printf '%-22s exit=%s (EXPECTED %s)\n' "$label" "$got" "$want"
	fi
}

check with-path /tmp/spdx-with-path.log 0 \
	"$repo/.github/scripts/check-spdx.sh"
check without-realpath /tmp/spdx-without-realpath.log 0 \
	env PATH="$bin" "$repo/.github/scripts/check-spdx.sh"

if diff -q "/tmp/spdx-with-path.log" "/tmp/spdx-without-realpath.log" >/dev/null; then
	printf '%-22s identical\n' "output"
else
	printf '%-22s DIFFERENT\n' "output"
	diff "/tmp/spdx-with-path.log" "/tmp/spdx-without-realpath.log" || true
fi