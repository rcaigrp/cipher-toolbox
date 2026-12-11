// CVE-2026-77624 / GHSA-xx8h-gw9m-m95p — Kargo generic /v1beta1/resources privilege escalation.
//
// Purpose: forensic scanning of exported manifests (GitOps repos, `kubectl get -o yaml` dumps,
// incident captures) for the artifact shapes the CVE describes. This is NOT a malware scanner;
// a hit means "an RBAC object of this shape exists in the scanned data" and must be reviewed.
//
// Tested with YARA 4.x (syntax/compile check and positive/negative sample matching).

rule Kargo_OIDC_Claim_Annotation
{
    meta:
        description = "ServiceAccount annotation rbac.kargo.akuity.io/claim.* — the identity-mapping mechanism abused by CVE-2026-77624"
        reference = "https://github.com/akuity/kargo/security/advisories/GHSA-xx8h-gw9m-m95p"
        cve = "2026-77624"
        severity = "high"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-10"
    strings:
        // annotation key as it appears in YAML manifests: rbac.kargo.akuity.io/claim.something
        $claim = /rbac\.kargo\.akuity\.io\/claim\.[A-Za-z0-9._-]+/
        // sanity context: must look like a ServiceAccount manifest
        $sa_kind = /kind:\s*ServiceAccount/
    condition:
        $claim and $sa_kind
}

rule Kargo_Role_Write_Without_Manageable_Annotation
{
    meta:
        description = "Role or RoleBinding manifest lacking Kargo's manageable annotation — objects written via the generic /v1beta1/resources path (CVE-2026-77624) arrive unannotated, objects via the fixed Role-management layer carry it"
        reference = "https://github.com/akuity/kargo/security/advisories/GHSA-xx8h-gw9m-m95p"
        cve = "2026-77624"
        severity = "medium"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-10"
    strings:
        $role = /kind:\s*Role\s*$/
        $rolebinding = /kind:\s*RoleBinding\s*$/
        $manageable = "manageable"
        $kargo_annotation = "rbac.kargo.akuity.io"
    condition:
        ($role or $rolebinding) and not $manageable and not $kargo_annotation
}

rule Kargo_ClusterRole_Binding_To_Privileged_Role
{
    meta:
        description = "RoleBinding or ClusterRoleBinding referencing a broad/wildcard permission (verbs: ['*'] or resources: ['*']) — the RoleBinding-to-powerful-Role chain from CVE-2026-77624"
        reference = "https://github.com/akuity/kargo/security/advisories/GHSA-xx8h-gw9m-m95p"
        cve = "2026-77624"
        severity = "high"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-10"
    strings:
        $binding = /kind:\s*(Cluster)?RoleBinding/
        $wildcard_verb = /verbs:\s*\[\s*"\*"\s*\]|-\s*"\*"/
        $wildcard_res = /resources:\s*\[\s*"\*"\s*\]|-\s*"\*"/
    condition:
        $binding and ($wildcard_verb or $wildcard_res)
}
