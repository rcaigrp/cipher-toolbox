#!/usr/bin/env bash
# check_exposure.sh - READ-ONLY exposure check for Mysoft Kargo CRM
# CVE-2026-19235 (unauthenticated SQLi, affects 03.045 before 04.0268)
# CVE-2026-19236 (authenticated SQLi -> command exec, affects 03.045 before 04.0266)
#
# Checks THIS machine only:
#   1. Is Kargo CRM installed / where (binary, web root, config, service)?
#   2. If a version is found, compare it against the fixed versions 04.0266 / 04.0268.
#   3. What services are listening on this host (exposed attack surface)?
#   4. If a web server is present, is it configured to front a Kargo CRM path?
#
# It never contacts any remote machine, never runs SQL, changes nothing.
# Exit codes: 0 = no Kargo CRM found / looks fine, 1 = vulnerable version found,
#             2 = Kargo CRM found but version unknown (treat as vulnerable).
set -u

RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; RST=$'\e[0m'
FIXED_SQLI_CE=04.0266      # CVE-2026-19236 fixed before this
FIXED_SQLI=04.0268         # CVE-2026-19235 fixed before this

verdict=0
found=0

echo "== Kargo CRM exposure check (read-only) - $(date -Is) =="

# --- 1. Locate a Kargo CRM installation -------------------------------------
echo "[1] Looking for Kargo CRM installations (paths and services)..."
kargo_paths=$(find /opt /srv /var/www /usr/local -maxdepth 4 \
    \( -iname "*kargo*crm*" -o -iname "*mysoft*" \) 2>/dev/null | head -20)
kargo_procs=$(pgrep -afil "kargo" 2>/dev/null | grep -viE "check_exposure|test_kit|grep" | head -10)

if [[ -z "$kargo_paths" && -z "$kargo_procs" ]]; then
    echo "    No Kargo CRM installation found on this machine."
    echo "${GRN}VERDICT: no Kargo CRM detected here - nothing to patch for CVE-2026-19235/19236.${RST}"
    echo "    (Absence of evidence: if you expect it here, check manually - it may run elsewhere.)"
    exit 0
fi
found=1
echo "    Found paths:"; echo "$kargo_paths" | sed 's/^/      /'
if [[ -n "$kargo_procs" ]]; then echo "    Found processes:"; echo "$kargo_procs" | sed 's/^/      /'; fi

# --- 2. Version detection ----------------------------------------------------
echo "[2] Looking for version strings near the installation..."
version=""
for root in $kargo_paths; do
    # common places: version files, release notes, app config, web.config
    while IFS= read -r f; do
        v=$(grep -rhoaE "(sur[üu]m|version|s[üu]r[üu]m)[\"':= ]+[0-9]{2}\.[0-9]{4}" "$f" 2>/dev/null | grep -oE "[0-9]{2}\.[0-9]{4}" | head -1)
        if [[ -n "$v" ]]; then version="$v"; echo "    Version '$v' found in: $f"; break 2; fi
    done < <(find "$root" -maxdepth 3 -type f \( -iname "*version*" -o -iname "*release*" -o -iname "appsettings*.json" -o -iname "web.config" -o -iname "*.ini" \) 2>/dev/null | head -40)
done

if [[ -z "$version" ]]; then
    echo "    No version string found automatically."
    verdict=2
    echo "${YEL}VERDICT: Kargo CRM present but version UNKNOWN - treat as vulnerable.${RST}"
    echo "    CVE-2026-19235 affects 03.045 .. before 04.0268; CVE-2026-19236 affects 03.045 .. before 04.0266."
    echo "    Ask the vendor/admin for the exact version and patch to 04.0268+."
else
    # compare two zero-padded dotted numbers: "04.0268" > "03.045"
    cmp_ok=$(printf '%s\n%s\n' "$FIXED_SQLI" "$version" | sort -CV 2>/dev/null && echo yes || echo no)
    if [[ "$cmp_ok" == "yes" ]]; then
        echo "${GRN}VERDICT: version $version >= $FIXED_SQLI - both CVEs fixed in this line.${RST}"
    else
        verdict=1
        echo "${RED}VERDICT: version $version < $FIXED_SQLI - VULNERABLE.${RST}"
        echo "    - CVE-2026-19235 (unauth SQLi, CVSS 9.8): fixed only from $FIXED_SQLI."
        if [[ $(printf '%s\n%s\n' "$FIXED_SQLI_CE" "$version" | sort -CV 2>/dev/null && echo y || echo n) == "n" ]]; then
            echo "    - CVE-2026-19236 (auth SQLi -> command exec): also still vulnerable (fixed from $FIXED_SQLI_CE)."
        else
            echo "    - CVE-2026-19236: fixed ($FIXED_SQLI_CE), but CVE-2026-19235 remains - patch to $FIXED_SQLI+."
        fi
    fi
fi

# --- 3. Listening services on THIS host --------------------------------------
echo "[3] Services listening on this host (local only, no remote contact):"
if command -v ss >/dev/null 2>&1; then
    ss -tulnp 2>/dev/null | sed 's/^/    /'
elif command -v netstat >/dev/null 2>&1; then
    netstat -tulnp 2>/dev/null | sed 's/^/    /'
else
    echo "    ss/netstat not available - cannot list listeners."
fi

# --- 4. Web server fronting check --------------------------------------------
echo "[4] Checking for a web server that may front Kargo CRM..."
if command -v systemctl >/dev/null 2>&1; then
    for svc in nginx apache2 httpd iis lighttpd caddy; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo "    Active web service: $svc"
            if grep -rli "kargo" /etc/nginx /etc/apache2 /etc/httpd 2>/dev/null | head -5 | sed 's/^/      config mentions kargo: /'; then
                :
            fi
        fi
    done
fi

echo
if [[ $verdict -eq 0 ]]; then
    echo "RESULT: no vulnerable Kargo CRM found (or already patched)."
elif [[ $verdict -eq 1 ]]; then
    echo "RESULT: VULNERABLE Kargo CRM detected - patch to 04.0268+ and review detection rules."
else
    echo "RESULT: INDETERMINATE - Kargo CRM present, version unknown; treat as vulnerable until proven patched."
fi
exit $verdict
