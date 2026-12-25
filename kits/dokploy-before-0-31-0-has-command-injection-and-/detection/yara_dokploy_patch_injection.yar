// YARA rules for CVE-2026-159640 (Dokploy patch filePath command injection / path traversal)
// Use to scan: Dokploy database dumps / backups, log exports, JSON request captures,
// and Dokploy source trees for code that still builds deploy patch commands without
// shell quoting / containment checks.
// Defensive triage only: matches stored or logged data that would trigger the flaw.

rule Dokploy_Patch_FilePath_Shell_Metacharacters_Stored
{
    meta:
        description = "Stored patch record (JSON/log) whose filePath carries shell metacharacters or traversal sequences"
        cve = "CVE-2026-159640"
        author = "cipher (Ryan's lab)"
        date = "2026-12-25"
        reference = "https://github.com/Dokploy/dokploy/security/advisories/GHSA-6hx3-6r7f-pw6w"

    strings:
        $filepath   = "filePath" nocase
        $traversal  = "../"
        $traversal2 = "..\\"
        $subst      = "$("
        $backtick   = "`"
        $devtcp     = "/dev/tcp/"
        $andor      = "&&"
        // code-context guard: the source-shape rule below handles real code files
        $fn         = "generateApplyPatchesCommand"

    condition:
        $filepath and not $fn and
        ( $traversal or $traversal2 or $subst or $backtick or $devtcp or $andor )
}

rule Dokploy_Patch_Source_Missing_Quoting_Before_0_31_0
{
    meta:
        description = "Dokploy <= 0.30.x source pattern: patch filePath concatenated into a shell command without shell-quote (pre-fix)"
        cve = "CVE-2026-159640"
        author = "cipher (Ryan's lab)"
        note = "Fuzzy match on the vulnerable code shape; confirm manually against the pinned source tree."
        date = "2026-12-25"

    strings:
        $fn         = "generateApplyPatchesCommand"
        $filep      = "filePath"
        $shellq     = "shell-quote" nocase
        $shellq2    = "shellQuote"

    condition:
        $fn and $filep and not ($shellq or $shellq2)
}
