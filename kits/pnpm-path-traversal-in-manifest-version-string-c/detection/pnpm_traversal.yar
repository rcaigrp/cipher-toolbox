rule pnpm_malicious_version_string {
    meta:
        description = "Detects version strings with path traversal"
        author = "Cipher"
    strings:
        $v_dots = "../"
        $v_dots_bs = "..\\"
        $v_slash_dots = "/../"
    condition:
        any of ($v_dots, $v_dots_bs, $v_slash_dots)
}