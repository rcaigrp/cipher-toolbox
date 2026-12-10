#!/usr/bin/env bash
# check_exposure.sh - READ-ONLY exposure check for double-template-rendering class.
# Defensive only. No network at all (not even localhost). Pure local file/log inspection.
#
# Checks:
#   (a) Airflow config load_examples disabled
#   (b) If airflow installed: informational grep of DAGs dir for operators with
#       template_fields on conn-id/path-like parameters (NOT a vulnerability verdict)
#   (c) n8n instance dir: informational grep for execute-command nodes
#   (d) Provided log files: grep for template delimiters in dagRun trigger POSTs
#
# Usage:
#   ./check_exposure.sh [--json] [--logs FILE ...] [--dags-dir DIR] [--n8n-dir DIR] [--airflow-cfg FILE]
#
# Exit code: always 0 (informational). Prints findings; exit 0 means "script ran".

set -u

JSON_MODE=0
LOG_FILES=()
DAGS_DIR=""
N8N_DIR=""
AIRFLOW_CFG=""

usage() {
    # Print the header comment block (lines starting with '#' at the top of the
    # file) and stop. Uses sed so it never picks up the inline "#### (a) ..."
    # section markers further down the script, and always exits - it must never
    # fall through into the scan.
    sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

die() {
    # die <message> - usage error, exit 2 (consistent with unknown-arg handling)
    echo "Error: $1" >&2
    echo "Run './check_exposure.sh --help' for usage." >&2
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --json) JSON_MODE=1; shift ;;
        --logs) shift; while [[ $# -gt 0 && "$1" != --* ]]; do LOG_FILES+=("$1"); shift; done ;;
        # Each option that takes a value checks it is actually present: with
        # `set -u`, "$2" on a bare flag aborts with "unbound variable".
        --dags-dir)    DAGS_DIR="${2:-}";    [[ -n "$DAGS_DIR" ]] || die "$1 requires a directory argument"; shift 2 ;;
        --n8n-dir)     N8N_DIR="${2:-}";     [[ -n "$N8N_DIR" ]]  || die "$1 requires a directory argument"; shift 2 ;;
        --airflow-cfg) AIRFLOW_CFG="${2:-}"; [[ -n "$AIRFLOW_CFG" ]] || die "$1 requires a file argument"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

FINDINGS=()
add_finding() { FINDINGS+=("$1"); }

json_escape() {
    # json_escape <text> - escape backslashes then double quotes so the value is
    # safe to embed in JSON. Log lines and paths routinely contain both.
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

note() {
    # note <severity: OK/INFO/WARN/NA> <message>
    if [[ $JSON_MODE -eq 1 ]]; then
        add_finding "{\"severity\": \"$1\", \"message\": \"$2\"}"
    else
        printf '[%s] %s\n' "$1" "$2"
    fi
}

########## (a) Airflow config: load_examples disabled ##########

check_airflow_cfg() {
    local cfg_candidates=(
        "$AIRFLOW_CFG"
        "$HOME/airflow/airflow.cfg"
        "/etc/airflow/airflow.cfg"
        "$HOME/.airflow/airflow.cfg"
    )
    local found_cfg=""
    for c in "${cfg_candidates[@]}"; do
        [[ -n "$c" && -f "$c" ]] && { found_cfg="$c"; break; }
    done

    if [[ -z "$found_cfg" ]]; then
        note "N/A" "airflow.cfg not found - airflow config check not applicable"
        return
    fi

    note "INFO" "Checking airflow config: $found_cfg"
    if grep -qE '^\s*load_examples\s*=\s*False' "$found_cfg"; then
        note "OK" "load_examples is disabled (False) in $found_cfg"
    elif grep -qE '^\s*load_examples\s*=\s*True' "$found_cfg"; then
        note "WARN" "load_examples is ENABLED in $found_cfg - set to False (see CVE-2020-11978 hardening guidance)"
    else
        note "WARN" "load_examples not explicitly set in $found_cfg - verify it is False in your deployed config"
    fi
}

########## (b) Airflow installed: informational DAG dir scan ##########

check_airflow_dags() {
    if ! command -v airflow >/dev/null 2>&1; then
        note "N/A" "airflow CLI not found - DAG directory scan not applicable"
        return
    fi

    local dags_dir="${DAGS_DIR:-${HOME}/airflow/dags}"
    if [[ ! -d "$dags_dir" ]]; then
        note "N/A" "DAGs directory $dags_dir does not exist - scan skipped"
        return
    fi

    note "INFO" "Scanning DAGs directory (informational only, NOT a vulnerability verdict): $dags_dir"

    # Informational grep: operators listing conn_id/dataset/table/bucket in template_fields
    # These are the parameter shapes abused in double-render class issues.
    local hits
    hits=$(grep -rn --include='*.py' -E "template_fields.*['\"](conn_id|dest_aws_conn_id|dataset_id|table_id|bucket)" "$dags_dir" 2>/dev/null | head -20)
    if [[ -n "$hits" ]]; then
        note "INFO" "Found $(( $(echo "$hits" | wc -l) )) operator(s) with conn-id/path params in template_fields (informational):"
        while IFS= read -r line; do
            note "INFO" "  $line"
        done <<< "$hits"
    else
        note "OK" "No obvious conn-id/path template_fields patterns found in $dags_dir (informational)"
    fi

    # Also check for the specific example DAGs that shipped with CVE-2020-11978
    local example_hits
    example_hits=$(find "$dags_dir" -name '*example*' -o -name '*Example*' 2>/dev/null | head -5)
    if [[ -n "$example_hits" ]]; then
        note "WARN" "Example DAG files found in dags dir - remove for hardening (see CVE-2020-11978)"
        while IFS= read -r f; do
            note "WARN" "  $f"
        done <<< "$example_hits"
    fi
}

########## (c) n8n instance dir: execute-command nodes ##########

check_n8n() {
    local n8n_dirs=(
        "$N8N_DIR"
        "$HOME/.n8n"
        "/opt/n8n"
    )
    local found=""
    for d in "${n8n_dirs[@]}"; do
        [[ -n "$d" && -d "$d" ]] && { found="$d"; break; }
    done

    if [[ -z "$found" ]]; then
        note "N/A" "n8n directory not found - n8n check not applicable"
        return
    fi

    note "INFO" "Checking n8n directory (informational): $found"

    # Grep workflow JSON for execute-command or expression nodes
    local cmd_hits
    cmd_hits=$(grep -rl --include='*.json' -E '"(n8n-nodes-base\.(executeCommand|code|function))"' "$found" 2>/dev/null | head -10)
    if [[ -n "$cmd_hits" ]]; then
        note "WARN" "Found workflow files with executeCommand/code/function nodes (informational - review for expression injection exposure):"
        while IFS= read -r f; do
            note "WARN" "  $f"
        done <<< "$cmd_hits"
    else
        note "OK" "No executeCommand/code/function nodes found in $found (informational)"
    fi
}

########## (d) Log files: template delimiters in dagRun trigger POSTs ##########

check_logs() {
    if [[ ${#LOG_FILES[@]} -eq 0 ]]; then
        # Default: look for common airflow log locations
        local default_logs=(
            "/var/log/airflow/webserver.log"
            "/var/log/airflow/scheduler.log"
            "$HOME/.airflow/logs/webserver.log"
        )
        for f in "${default_logs[@]}"; do
            [[ -f "$f" ]] && LOG_FILES+=("$f")
        done
    fi

    if [[ ${#LOG_FILES[@]} -eq 0 ]]; then
        note "N/A" "No log files provided or found - delimiter check not applicable"
        return
    fi

    note "INFO" "Checking ${#LOG_FILES[@]} log file(s) for template delimiters in dagRun POSTs"

    # The core detector: look for POST lines to dagRuns endpoints that contain
    # template delimiters. This is the exact grep the tests validate against.
    local total_hits=0
    for f in "${LOG_FILES[@]}"; do
        if [[ ! -f "$f" ]]; then
            note "WARN" "Log file not found: $f"
            continue
        fi
        # grep for: POST + /dagRuns + {{ or {%
        local hits
        hits=$(grep -nE '(POST.*dagRuns|dagRuns.*POST).*(\{\{|\{%)' "$f" 2>/dev/null)
        if [[ -n "$hits" ]]; then
            local count
            count=$(echo "$hits" | wc -l)
            total_hits=$((total_hits + count))
            note "WARN" "$f: $count line(s) with template delimiters in dagRun POSTs (potential double-render injection):"
            while IFS= read -r line; do
                if [[ $JSON_MODE -eq 1 ]]; then
                    note "WARN" "  $(json_escape "$line")"
                else
                    note "WARN" "  $line"
                fi
            done <<< "$hits"
        fi
    done

    if [[ $total_hits -eq 0 ]]; then
        note "OK" "No template delimiters found in dagRun POST lines across provided logs"
    else
        note "WARN" "Total: $total_hits suspicious line(s). Investigate raw dag_run.conf values in metadata DB."
    fi
}

########## Main ##########

check_airflow_cfg
check_airflow_dags
check_n8n
check_logs

if [[ $JSON_MODE -eq 1 ]]; then
    echo "{"
    echo '  "script": "check_exposure.sh",'
    echo '  "findings": ['
    for i in "${!FINDINGS[@]}"; do
        [[ $i -gt 0 ]] && echo ","
        printf '    %s' "${FINDINGS[$i]}"
    done
    echo ""
    echo "  ]"
    echo "}"
fi

exit 0