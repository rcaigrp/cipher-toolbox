#!/usr/bin/env bash
# mitigate.sh — CVE-2026-77624 (Kargo generic /v1beta1/resources privilege escalation).
#
# DRY-RUN BY DEFAULT: prints every step and the exact command/snippet it would use.
# Nothing is changed unless you pass --apply, and even with --apply this script only:
#   - checks local tooling/versions (read-only),
#   - writes hardening SNIPPET FILES into ./mitigate-output/ (never touches a live cluster
#     or your ingress config directly),
#   - prints the cluster-side audit/rotation checklist for a human to execute.
#
# Usage:
#   ./mitigate.sh            # dry run
#   ./mitigate.sh --apply    # write snippet files to ./mitigate-output/ and print next steps
set -euo pipefail

APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1
OUT="$(dirname "$0")/mitigate-output"

echo "=== CVE-2026-77624 mitigation (mode: $([[ $APPLY == 1 ]] && echo APPLY || echo DRY-RUN)) ==="
echo

# --- 1. Version check (read-only) -------------------------------------------------------------
echo "[1/5] Kargo version check"
if command -v kargo >/dev/null 2>&1; then
    V="$(kargo version 2>&1 | head -1 || true)"
    echo "      found: ${V:-unknown}"
    echo "      AFFECTED RANGE (NVD): 0.1.0 through 1.9.10, 1.10.9, 1.11.12, 1.12.0."
    echo "      Action: upgrade to the newest release on the affected branch."
    echo "      UNVERIFIED: exact fixed patch versions — confirm at"
    echo "      https://github.com/akuity/kargo/releases and GHSA-xx8h-gw9m-m95p before trusting a number."
else
    echo "      no kargo binary on this machine — version check skipped (run it on the cluster host / CI images)."
fi
echo

# --- 2. Network-layer restriction of the generic endpoints -------------------------------------
echo "[2/5] Restrict POST/PUT /v1beta1/resources at the network layer (gate the generic endpoints until patched)"
SURICATA_SNIPPET='alert http any any -> $HOME_NET any (msg:"CVE-2026-77624 BLOCK Kargo generic resources write"; flow:to_server,established; http.method; content:"POST"; http.uri; content:"/v1beta1/resources"; nocase; sid:2026101; rev:1; classtype:policy-violation; metadata:cve 2026-77624;)'
NGINX_SNIPPET='# In the server/location block that proxies the Kargo API:
location ~ ^/v1beta1/resources$ {
    # Only the admin group may use the generic create/apply endpoint.
    # Adjust the allow/deny list to your admin source ranges / auth.
    deny all;
    # allow 10.0.0.0/8;   <- kargo admins only
    # auth_request /admin-check;
    proxy_pass http://kargo-api;
}'

if [[ $APPLY == 1 ]]; then
    mkdir -p "$OUT"
    printf '%s\n' "$SURICATA_SNIPPET" > "$OUT/block-generic-resources.rules"
    printf '%s\n' "$NGINX_SNIPPET"    > "$OUT/nginx-deny-generic-resources.conf"
    echo "      WROTE: $OUT/block-generic-resources.rules"
    echo "      WROTE: $OUT/nginx-deny-generic-resources.conf"
    echo "      Review, then deploy via your normal Suricata / ingress change process."
else
    echo "      Would write the same two snippet files to $OUT/ with --apply."
    echo "      Suricata block rule (sid 2026101):"
    echo "        $SURICATA_SNIPPET"
    echo "      nginx location deny:"
    echo "$NGINX_SNIPPET" | sed 's/^/        /'
fi
echo

# --- 3. Cluster-side audit (human executes; this script never talks to a cluster) --------------
echo "[3/5] Audit RBAC writes (run against your Kargo clusters — read-only)"
cat <<'AUDITEOF'
      kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '
        .items[] | select(.rules // [] | any((.verbs // []) | index("*")) or ((.resources // []) | index("*")))
        | [.kind, .metadata.namespace // "-", .metadata.name, ((.roleRef.kind // "?") + "/" + (.roleRef.name // "?"))] | @tsv'

      kubectl get serviceaccounts -A -o json | jq -r '
        .items[] | . as $sa | (.metadata.annotations // {}) | to_entries[]
        | select(.key | startswith("rbac.kargo.akuity.io/claim"))
        | [$sa.metadata.namespace, $sa.metadata.name, .key, .value] | @tsv'

      # Then pull audit-log history for roles/rolebindings/serviceaccounts writes (see detection/hunt.md)
      # and attribute every hit to a reviewed change.
AUDITEOF
echo

# --- 4. Rotation checklist ----------------------------------------------------------------------
echo "[4/5] Rotation (if audit shows unexplained RBAC writes)"
cat <<'ROTEOF'
      Project-admin access includes Secrets/credentials (per NVD description). If you find
      unexplained Role/RoleBinding/ServiceAccount-claim writes:
        - rotate every Secret/credential in the affected project namespace(s),
        - re-issue deploy tokens and OIDC-mapped accounts,
        - review the Kargo API server service account permissions and trim cluster-wide write rights.
ROTEOF
echo

# --- 5. Admission-policy kill-switch for the bug class ------------------------------------------
echo "[5/5] Class-wide defense: deny RBAC writes except from the named admin controller identity"
GATEKEEPER_SNIPPET=$(cat <<'SNIPPETF'
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredLabels
metadata:
  name: deny-rbac-writes-outside-admin-controller
spec:
  match:
    kinds:
      - apiGroups: ["rbac.authorization.k8s.io"]
        kinds: ["Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"]
# SKELETON ONLY — adapt to your admission controller. Use the deny mechanism of Gatekeeper,
# Kyverno validation, or an OPA ConstraintTemplate to REJECT create/update of RBAC objects
# unless request.userInfo.username is in the admin controller allowlist.
# Kyverno policy skeleton (adapt names/allowlist):
#   apiVersion: kyverno.io/v1
#   kind: ClusterPolicy
#   spec:
#     validationFailureAction: Enforce
#     rules:
#       - name: deny-rbac-writes
#         match:
#           any:
#           - resources:
#               kinds: [Role, RoleBinding, ClusterRole, ClusterRoleBinding]
#         validate:
#           message: "RBAC writes only from the Kargo admin controller identity"
#           deny:
#             conditions:
#               all:
#               - key: "{{ request.userInfo.username }}"
#                 pattern: "system:serviceaccount:kargo:admin-*"
SNIPPETF
)

if [[ $APPLY == 1 ]]; then
    mkdir -p "$OUT"
    printf '%s\n' "$GATEKEEPER_SNIPPET" > "$OUT/admission-deny-rbac-writes.yaml"
    echo "      WROTE: $OUT/admission-deny-rbac-writes.yaml (skeleton — adapt to your admission controller)"
else
    echo "      Would write the same skeleton to $OUT/admission-deny-rbac-writes.yaml with --apply:"
    echo "$GATEKEEPER_SNIPPET" | sed 's/^/        /'
fi
echo

if [[ $APPLY == 1 ]]; then
    echo "Done. Snippets in $OUT/. Nothing was applied to any cluster or service."
else
    echo "DRY RUN complete — no files written. Re-run with --apply to emit snippet files into $OUT/."
fi
