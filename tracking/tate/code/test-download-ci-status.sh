#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# My tests for .github/scripts/download-ci-status.sh, added by PR #675
# ("ci: publish a snapshot for the main status dashboard", merged
# 2026-12-23 as 348cb33bf).
#
# What it does: runs the real script with a stand-in for `gh` that answers
# exactly the calls the script makes, from fixtures the test writes. No
# network, no token, no GitHub. What is checked:
#
#   * which workflow run's snapshot the script picks (cases 1-3),
#   * what the caller (the deploy job in docs.yml) can tell happened,
#     because the workflow runs that step with continue-on-error,
#   * that the stand-in answers `gh api --paginate` the way gh really
#     answers it (model check): with --jq, each page is filtered and the
#     filtered documents come out joined by one newline.
#
# The stand-in applies the script's own --jq expressions with jq, the same
# jq engine gh uses, so the filtering is the project's, not mine.
#
# Usage:  sh test-download-ci-status.sh [path-to-src]
# Prints one line per check and a final count; exits 1 if any check fails.

set -u

src=${1:-../src}
script=$src/.github/scripts/download-ci-status.sh
[ -r "$script" ] || { echo "cannot read $script" >&2; exit 2; }
for tool in jq shellcheck; do
	command -v "$tool" >/dev/null || { echo "$tool is needed" >&2; exit 2; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
mkdir -p "$tmp/bin" "$tmp/fixtures" "$tmp/out" "$tmp/trace"
out=$tmp/out

# ---- the `gh` stand-in ------------------------------------------------------
#
# Answers the calls the script makes:
#   gh api --paginate repos/$GITHUB_REPOSITORY/actions/artifacts?name=ci-status&per_page=100 --jq EXPR
#   gh api    repos/$GITHUB_REPOSITORY/actions/runs/$ID           --jq EXPR
#   gh run download $ID --name ci-status --dir DIR
#
# The artifacts call is answered from FIXTURE_DIR/artifacts.json, split into
# pages of GH_PAGESIZE artifacts each (default: one page holding all of them,
# which is what happens with fewer than per_page=100 matches). The model
# check sets GH_PAGESIZE=1 so the answer comes back on two pages, like gh's.
cat >"$tmp/bin/gh" <<'GHEOF'
#!/bin/sh
trace() { printf '%s\n' "$*" >>"${GH_TRACE:-/dev/null}"; }

if [ "$1" = run ]; then                      # gh run download <id> --name X --dir Y
	shift                        # the word "download"
	id= dir=. name=
	while [ $# -gt 0 ]; do
		case $1 in
		--dir) dir=$2; shift ;;
		--name) name=$2; shift ;;
		*) id=$1 ;;              # the run id is the one argument that is not a flag
		esac
		shift
	done
	trace "run download $id --name $name --dir $dir"
	echo "selected=$id" >"$dir/CHOSEN"
	printf '{"generated_at":1,"actions":[],"external":{}}\n' >"$dir/ci-status.json"
	exit 0
fi
[ "$1" = api ] || { echo "stand-in: unsupported gh command: $*" >&2; exit 64; }
shift

paginate=0
if [ "$1" = --paginate ]; then paginate=1; shift; fi

path= jq=
while [ $# -gt 0 ]; do
	case $1 in
	--jq) jq=$2; shift ;;
	*) path=$path$1 ;;
	esac
	shift
done
[ -n "$path" ] || { echo "stand-in: gh api called without a path" >&2; exit 64; }
trace "api$([ $paginate = 1 ] && echo ' --paginate') $path --jq $jq"

if [ "$GH_FAIL" = 1 ]; then
	echo "gh: HTTP 403: rate limit exceeded" >&2
	exit 1
fi

case $path in
repos/*/actions/artifacts*)
	src=$GH_FIXTURE_DIR/artifacts.json
	if [ ! -f "$src" ]; then
		printf '{"total_count":0,"artifacts":[]}\n' >"$src"
	fi
	pagesize=${GH_PAGESIZE:-1}
	total=$(jq '.artifacts | length' "$src")
	if [ "$total" -le "$pagesize" ]; then
		# one page, like gh with --paginate when everything fits
		jq -r "$jq" "$src"
		exit 0
	fi
	n=$pagesize
	i=0
	while [ $((i * n)) -lt "$total" ]; do
		jq -r --argjson a $((i * n)) --argjson b "$n" \
			'{total_count: (.artifacts | length), artifacts: .artifacts[$a:$a+$b]}' "$src" \
			| jq -r "$jq"
		i=$((i + 1))
	done
	;;
repos/*/actions/runs/*)
	id=${path##*/}
	jq -r "$jq" "$GH_FIXTURE_DIR/run-$id.json"
	;;
*)
	echo "stand-in: unhandled API path: $path" >&2
	exit 64
	;;
esac
GHEOF
chmod +x "$tmp/bin/gh"

failures=0

check() { # check <name> <want> <got>
	local_name=$1 want=$2 got=$3
	checks=$((checks + 1))
	if [ "$want" = "$got" ]; then
		echo "  ok   $local_name"
	else
		failures=$((failures + 1))
		echo "  FAIL $local_name: expected '$want', got '$got'"
	fi
}

artifacts() { # artifacts <age>:<expired>:<run id> …   (newest first)
	printf '{"total_count":%s,"artifacts":[' "$#" >"$tmp/fixtures/artifacts.json"
	first=1
	for spec in $*; do
		id=${spec%%:*}; rest=${spec#*:}; exp=${rest%%:*}; run=${rest##*:}
		[ "$first" = 1 ] || printf ',' >>"$tmp/fixtures/artifacts.json"
		first=
		printf '{"id":%s,"name":"ci-status","expired":%s,"created_at":"2026-12-23T17:00:00Z","workflow_run":{"id":%s,"head_branch":"main"}}' \
			"$id" "$exp" "$run" >>"$tmp/fixtures/artifacts.json"
	done
	printf ']}\n' >>"$tmp/fixtures/artifacts.json"
}

run_of() { # run_of <id> <workflow file> <event>
	printf '{"id":%s,"head_branch":"main","event":"%s","path":"%s"}\n' \
		"$1" "$3" "$2" >"$tmp/fixtures/run-$1.json"
}

clear_out() { rm -f "$out"/* ; rm -f "$tmp/trace"/*; }

run_script() { # run_script [env assignments…]
	clear_out
	env PATH="$tmp/bin:/usr/local/bin:/usr/bin:/bin" \
		GH_FIXTURE_DIR="$tmp/fixtures" \
		GH_TRACE="$tmp/trace/calls.txt" \
		GITHUB_REPOSITORY=shirudo-dev/shirudo \
		${GH_PAGESIZE:+GH_PAGESIZE=$GH_PAGESIZE} \
		${GH_FAIL:+GH_FAIL=$GH_FAIL} \
		sh "$script" "$out" >"$tmp/log" 2>&1
	result=$?
	log=$(cat "$tmp/log")
	chosen=; [ -r "$out/CHOSEN" ] && chosen=$(sed 's/selected=//' "$out/CHOSEN")
	published=; [ -r "$out/ci-status.json" ] && published=yes
}

echo "download-ci-status.sh  (under test: $script)"

echo ""
echo "model check: the stand-in answers --paginate the way gh api does"
echo "             (2 artifacts, GH_PAGESIZE=1, so the answer comes back"
echo "              on two pages, joined by a newline: 2001 then 2002)"
artifacts "30:false:2001" "31:true:2002"
run_of 2001 .github/workflows/docs.yml workflow_run
run_of 2002 .github/workflows/main-status.yml workflow_run
GH_PAGESIZE=1 run_script
check "the script exits 0 on a two-page answer" 0 "$result"
check "first page's candidate is seen: asked for run 2001's path" 1 "$(grep -c 'api repos/shirudo-dev/shirudo/actions/runs/2001 --jq' "$tmp/trace/calls.txt")"
check "2001 is a docs build's run, so it is passed over" "" "$chosen"
check "second page's candidate is seen: asked for run 2002's path" 1 "$(grep -c 'api repos/shirudo-dev/shirudo/actions/runs/2002 --jq' "$tmp/trace/calls.txt")"
check "2002 is a Main status run, so its snapshot is taken" 2002 "$chosen"

echo ""
echo "case 1: one snapshot, taken from a Main status run on main"
artifacts "30:false:2001"
run_of 2001 .github/workflows/main-status.yml workflow_run
run_script
check "exits 0" 0 "$result"
check "downloads from run 2001" 2001 "$chosen"
check "leaves a snapshot in the output directory" yes "$published"
check "asked for main's artifacts by name, paginated" 1 "$(grep -c 'api --paginate repos/shirudo-dev/shirudo/actions/artifacts?name=ci-status&per_page=100 --jq' "$tmp/trace/calls.txt")"
check "downloaded the ci-status artifact of that one run" 1 "$(grep -c 'run download 2001 --name ci-status --dir' "$tmp/trace/calls.txt")"

echo ""
echo "case 2: the newest unexpired snapshot on main is a docs build's own"
artifacts "30:false:2001 20:false:2002 10:true:1999"
run_of 2001 .github/workflows/docs.yml push
run_of 2002 .github/workflows/main-status.yml workflow_run
run_of 1999 .github/workflows/main-status.yml workflow_run
run_script
check "exits 0" 0 "$result"
check "walks past 2001 and 1999 and takes 2002" 2002 "$chosen"
check "leaves a snapshot in the output directory" yes "$published"

echo ""
echo "case 3: no snapshot at all"
artifacts
run_script
check "exits 0 (the step is continue-on-error)" 0 "$result"
check "publishes nothing" "" "$chosen"
echo "       what the script printed on that path: ${log:-<nothing at all>}"

echo ""
echo "case 4: gh itself fails (rate limit, auth, network)"
artifacts "30:false:2001"
run_of 2001 .github/workflows/main-status.yml workflow_run
GH_FAIL=1 run_script
check "exits non-zero" 1 "$result"
check "prints why" yes "$(grep -q 'HTTP 403' "$tmp/log" && echo yes)"

echo ""
echo "shellcheck on the script under test"
check "no findings" "" "$(cd "$src" && shellcheck .github/scripts/download-ci-status.sh 2>&1 | grep -v '^$' | head -20)"

echo ""
echo "$checks checks, $failures failed"
[ "$failures" -eq 0 ] || exit 1
exit 0