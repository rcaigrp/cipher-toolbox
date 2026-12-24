#!/usr/bin/env bash
# check.sh — READ-ONLY exposure check for the embedded-Chromium-fork class.
# Looks for installed Electron/CEF apps on THIS machine and reports the
# Chromium/Electron/Node versions each one embeds, flagging engines older
# than a baseline you provide. Touches nothing, starts nothing, scans nothing:
# it only reads package.json text and version strings out of app binaries.
#
# Usage:
#   ./check.sh [--baseline-electron MAJOR] [--dirs DIR [DIR...]] [-h|--help]
#
# Defaults: baseline = latest Electron major known at kit time (see FORESIGHT.md).
# Searches common app dirs under the given --dirs (default: typical Linux install
# locations only; it does NOT walk your whole disk).
set -euo pipefail

usage() {
  sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
}

BASELINE="${BASELINE:-41}"   # Electron major that current Chromium patches track; set to your floor.
DIRS=(/usr/share /usr/lib /opt /snap ~/.local/share /var/lib/flatpak/app)

need_value() { # flag, value-or-empty
  if [[ -z "${2:-}" || "${2:-}" == --* ]]; then
    echo "error: $1 needs a value" >&2
    usage >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --baseline-electron) need_value "$1" "${2:-}"; BASELINE="$2"; shift 2;;
    --dirs) shift; DIRS=("$@"); break;;
    *) echo "unknown arg: $1" >&2; usage >&2; exit 2;;
  esac
done

if [[ ! "$BASELINE" =~ ^[0-9]+$ ]]; then
  echo "error: --baseline-electron must be a number (got: $BASELINE)" >&2
  exit 2
fi

echo "== embedded-browser-fork exposure check (read-only) =="
echo "baseline Electron major: ${BASELINE}"
echo "searching: ${DIRS[*]}"
echo

found=0
stale=0
reported=0

# Reports a package.json only once, and names it the way its app is known:
# first the real app dir (e.g. "MyApp/resources/app/package.json"), then the
# bundled electron copy (".../resources/node_modules/electron/package.json").
report_pj() { # path, app-root
  local pj="$1" approot="$2" key
  case "$pj" in
    */resources/node_modules/*) return 0 ;;   # the engine copy is folded into its app
  esac
  key="$pj"
  case "$pj" in
    */resources/app/package.json) key="${pj%/*/*}||app" ;;  # real app package wins
  esac
  [[ -n "${SEEN_PJ[$key]+x}" ]] && return 0
  SEEN_PJ[$key]=1
  reported=$((reported+1))
  echo "$approot|$pj"
}

pj_version() { # path -> first "version": "..." value
  grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' "$1" 2>/dev/null \
    | head -1 | sed -E 's/.*:[[:space:]]*"([^"]+)"/\1/' || true
}

pj_electron() { # path -> electron dep version (or the bundled copy's own version)
  local pj="$1" v bundled
  v="$(grep -oE '"electron"[[:space:]]*:[[:space:]]*"[~^>=]*[0-9.]+' "$pj" 2>/dev/null \
        | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  if [[ -z "$v" ]]; then   # packaged apps: the engine version lives in node_modules/electron
    bundled="$(dirname "$pj")/node_modules/electron/package.json"
    [[ -f "$bundled" ]] && v="$(pj_version "$bundled")"
  fi
  echo "$v"
}

declare -A SEEN_PJ=()

# 1) Electron apps: the binary itself is an Electron runtime; version is in
#    resources/electron.asar or via the app's package.json inside app.asar.
#    We only read version strings — never execute the app.
for base in "${DIRS[@]}"; do
  [[ -d "$base" ]] || continue
  # app.asar next to a .asar-adjacent package.json, or dist directory
  while IFS= read -r -d '' pj; do
    rel="${pj#"$base"/}"
    # app dir = path up to /resources (that is the product name on disk)
    appname="${rel%%/resources/*}"
    if [[ "$appname" == "$rel" ]]; then appname="$(basename "$base")"; fi
    entry="$(report_pj "$pj" "$appname")" || continue
    [[ -n "$entry" ]] || continue
    appname="${entry%%|*}"; pj="${entry#*|}"
    found=$((found+1))
    version="$(pj_version "$pj")"
    # electron dep from dependencies/devDependencies, else the bundled engine copy
    electron="$(pj_electron "$pj")"
    if [[ -z "$version" ]]; then version="(unknown)"; fi
    if [[ -z "$electron" ]]; then
      echo "  [?]  ${appname} — no electron dep version in package.json ($pj)"
    else
      major="${electron%%.*}"
      if [[ "$major" =~ ^[0-9]+$ ]] && (( major < BASELINE )); then
        echo "  [STALE] ${appname} — electron ${electron} (< baseline ${BASELINE}) — engine likely carries unfixed Chromium CVEs ($pj)"
        stale=$((stale+1))
      else
        echo "  [ok]   ${appname} — electron ${electron} ($pj)"
      fi
    fi
  done < <(find "$base" -maxdepth 6 -name package.json -path '*resources*' -print0 2>/dev/null || true)
done

# 1b) Electron version embedded in the runtime binary itself (what the app
#     actually ships, even when the app package.json says nothing useful).
#     Read with strings only — the binary is never executed.
for base in "${DIRS[@]}"; do
  [[ -d "$base" ]] || continue
  while IFS= read -r -d '' bin; do
    rel="${bin#"$base"/}"; appname="${rel%%/*}"
    key="bin|$bin"
    [[ -n "${SEEN_PJ[$key]+x}" ]] && continue
    SEEN_PJ[$key]=1
    vstr="$(strings -a "$bin" 2>/dev/null | grep -oE 'Electron/[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    if [[ -z "$vstr" ]]; then
      vstr="$(grep -aoE 'Electron/[0-9]+\.[0-9]+\.[0-9]+' "$bin" 2>/dev/null | head -1 || true)"
    fi
    if [[ -z "$vstr" ]]; then continue; fi
    found=$((found+1))
    electron="${vstr#Electron/}"
    major="${electron%%.*}"
    if (( major < BASELINE )); then
      echo "  [STALE] ${appname} — electron ${electron} embedded in binary (< baseline ${BASELINE}) ($bin)"
      stale=$((stale+1))
    else
      echo "  [ok]   ${appname} — electron ${electron} embedded in binary ($bin)"
    fi
  done < <(find "$base" -maxdepth 4 -type f -name electron -print0 2>/dev/null || true)
done

# 2) Any libchromiumembedded / CEF libs present?
for base in "${DIRS[@]}"; do
  [[ -d "$base" ]] || continue
  while IFS= read -r -d '' lib; do
    found=$((found+1))
    echo "  [CEF] $(basename "$lib")"
  done < <(find "$base" -maxdepth 5 \( -name 'libcef*' -o -name '*CefSharp*' \) -print0 2>/dev/null || true)
done

# 3) Snap/flatpak Electron runtimes with embedded versions (also under --dirs)
declare -A PKGS=()
for base in "${DIRS[@]}"; do
  [[ -d "$base" ]] || continue
  while IFS= read -r -d '' pkg; do
    [[ -n "${PKGS[$pkg]+x}" ]] && continue
    PKGS[$pkg]=1
    found=$((found+1))
    ver="$(grep -oE '"electron"\s*:\s*"[~^>=]*[0-9.]+' "$pkg" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    echo "  [pkg] $pkg ${ver:+(electron $ver)}"
  done < <(find "$base" -maxdepth 6 \( -path '/snap/*/current/package.json' -o -path '*flatpak*package.json' \) -print0 2>/dev/null || true)
done

echo
echo "apps/components found: $found"
echo "flagged stale engines: $stale"
if (( stale > 0 )); then
  echo "ACTION: contact each vendor for an updated Electron line; until then run these"
  echo "apps as standard user, never elevated, and watch detections/ for behaviour alerts."
fi