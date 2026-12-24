#!/bin/sh
# Reproduce one CI proof failure locally: 14 GB cap as .github/scripts/proofs.sh.
# Usage: run-one.sh <name>   (from this dir; logs -> proofs-1220/<name>.log)
set -u
name=$1
src=/home/mind/bots/cipher/tracking/tate/src
out=/home/mind/bots/cipher/tracking/tate/code/proofs-1220
mkdir -p "$out/work/$name"
cd "$src/testing/proofs/cbmc" || exit 9
ulimit -v $((14000000 - 1024)) || exit 9
TMPDIR=$out/work/$name PATH="$src/build/cbmc/usr/bin:$PATH" \
  timeout 1800 sh run.sh -v "$name" </dev/null >"$out/$name.log" 2>&1
echo "$name exit=$?"
