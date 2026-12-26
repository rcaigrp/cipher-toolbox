#!/usr/bin/env bash
# check_mtls_exposure.sh — READ-ONLY exposure check for the mTLS trust-boundary class.
# Answers: "does this host ship a TLS library version where a peer-identity check could be
# decided by the wrong code (see FORESIGHT.md)?" and "does any local nginx config run mTLS?"
#
# It changes NOTHING: no installs, no config edits, no network connections to other hosts.
# Exit code: 0 = no known-class exposure found, 1 = exposure found, 2 = usage error.

set -u
FOUND=0
REPORT=()

note() { REPORT+=("$1"); }

# ---------------------------------------------------------------- 1. TLS library inventory
check_pkg() {
    # $1 = package name glob, $2 = human label
    local pkgs
    pkgs=$(dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | grep -iE "^($1) " || true)
    if [ -n "$pkgs" ]; then
        note "FOUND package(s): $pkgs  [$2]"
        FOUND=1
    else
        note "not installed: $2"
    fi
}

# wolfSSL < 5.9.6: the three confirmed client-cert bypasses (oss-security 2026-12-25)
check_wolfssl() {
    local line ver major minor patch
    line=$(dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | grep -iE '^(libwolfssl[0-9.]*|wolfssl) ' | head -1) || true
    [ -n "$line" ] || { note "wolfSSL package not installed"; return; }
    ver=$(echo "$line" | awk '{print $2}')
    # Affected: 4.2.0-5.9.4 (bug A), 5.6.0-5.9.4 (bugs B/C). Fixed in 5.9.6.
    # Compare major.minor.patch numerically, ignoring distro suffixes (e.g. -0ubuntu1).
    major=$(printf '%s' "$ver" | sed -E 's/^([0-9]+).*/\1/')
    minor=$(printf '%s' "$ver" | sed -E 's/^[0-9]+\.([0-9]+).*/\1/')
    patch=$(printf '%s' "$ver" | sed -E 's/^[0-9]+\.[0-9]+\.?([0-9]*).*/\1/')
    case "$major" in ''|*[!0-9]*) major=0 ;; esac
    case "$minor" in ''|*[!0-9]*) minor=0 ;; esac
    case "$patch" in ''|*[!0-9]*) patch=0 ;; esac
    if [ "$major" -gt 5 ] \
       || { [ "$major" -eq 5 ] && [ "$minor" -gt 9 ]; } \
       || { [ "$major" -eq 5 ] && [ "$minor" -eq 9 ] && [ "$patch" -ge 6 ]; }; then
        note "wolfSSL $ver installed (>= 5.9.6, class fixed)"
    else
        note "FOUND wolfSSL $ver < 5.9.6 — client-cert bypass class (oss-security 2026-12-25)"
        FOUND=1
    fi
}
check_wolfssl

# Old OpenSSL lines with a history of verification-flag bugs (CVE-2023-0286, CVE-2023-0466)
if command -v openssl >/dev/null 2>&1; then
    osl=$(openssl version 2>/dev/null | awk '{print $2}')
    note "system OpenSSL: ${osl:-unknown}"
fi

# ------------------------------------------------- 2. Shared-object scan (statically bundled libs)
# Some appliances bundle TLS libs as bare .so names that dpkg doesn't know.
# dpkg-owned libraries are skipped (already covered by section 1 / package DB) to avoid
# noise from distro libs whose version is in the package name.
dpkg_owned() {
    dpkg-query -S "$1" 2>/dev/null | head -1 | grep -q . && return 0 || return 1
}
ver_from_lib() {
    # $1 = library path; print a version string found in it, else "unknown"
    local v
    v=$(strings "$1" 2>/dev/null | grep -m1 -oiE '(wolfssl|openssl|gnutls|mbed tls|libressl)[ -]?v?[0-9]+\.[0-9]+[0-9.a-z]*' || true)
    echo "${v:-unknown}"
}
scan_so() {
    local dir hits f v
    for dir in /usr/local/lib /opt /usr/lib; do
        [ -d "$dir" ] || continue
        hits=$(find "$dir" -maxdepth 4 \( -name 'libwolfssl*.so*' -o -name 'libssl*.so*' -o -name 'libgnutls*.so*' -o -name 'libmbedcrypto*.so*' -o -name 'libressl*.so*' \) -type f 2>/dev/null | head -20 || true)
        [ -n "$hits" ] || continue
        while IFS= read -r f; do
            dpkg_owned "$f" && continue
            v=$(ver_from_lib "$f")
            note "BUNDLED TLS object not owned by dpkg: $f (version string: $v) — inspect, appliances often ship these"
            FOUND=1
        done <<< "$hits"
    done
}
scan_so

# ------------------------------------------------- 3. Local mTLS posture (nginx, if present)
if command -v nginx >/dev/null 2>&1; then
    note "nginx present — scanning configs for mTLS directives (read-only)"
    cfg=$(nginx -t 2>&1 >/dev/null; echo)
    ng=$(grep -RniE 'ssl_verify_client|ssl_client_certificate|ssl_verify_depth' /etc/nginx 2>/dev/null | head -20 || true)
    if [ -n "$ng" ]; then
        note "mTLS directives found:"
        while IFS= read -r line; do note "  $line"; done <<< "$ng"
        if ! grep -RqiE 'ssl_verify_depth' /etc/nginx 2>/dev/null; then
            note "WARN: ssl_verify_client set but ssl_verify_depth NOT set anywhere (chain-depth hardening missing)"
        fi
    else
        note "nginx present but no ssl_verify_client directives in /etc/nginx (no local mTLS gate found)"
    fi
else
    note "nginx not installed — skipping mTLS config scan"
fi

# ------------------------------------------------- 4. Go binaries (crypto/tls class shapes)
go_bins=$(find /usr/local/bin /opt -maxdepth 2 -type f -perm -u+x -exec sh -c 'head -c 32 "$1" | grep -q "Go build" 2>/dev/null && echo "$1"' _ {} \; 2>/dev/null | head -10 || true)
if [ -n "$go_bins" ]; then
    note "Go binaries found (crypto/tls verification bugs: CVE-2025-68121 resumption/Config-mutation class):"
    while IFS= read -r b; do note "  $b"; done <<< "$go_bins"
    note "  -> check 'go version -m <bin>' for crypto/tls-relevant Go version"
fi

# ---------------------------------------------------------------- report
echo "== mTLS trust-boundary exposure check (READ-ONLY) =="
for r in "${REPORT[@]}"; do echo "$r"; done
echo
if [ "$FOUND" -eq 1 ]; then
    echo "RESULT: EXPOSED-CLASS artifacts found. See FORESIGHT.md §5 for what to do."
    exit 1
else
    echo "RESULT: no known-class exposure found on this host."
    exit 0
fi