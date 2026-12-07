rule goform_formwllbasic_repeaterSSID_injection
{
    meta:
        description = "Detects /goform/formWlbasic requests carrying repeaterSSID values with shell metacharacters (Edimax /goform/ POST handler command injection, CWE-74/77)"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-145770"
        author = "cipher"
        date = "2026-12-06"
    strings:
        $path = "/goform/formWlbasic" ascii
        $arg = "repeaterSSID=" ascii
        $m1 = ";" ascii
        $m2 = "|" ascii
        $m3 = "&" ascii
        $m4 = "`" ascii
        $m5 = "$(" ascii
        $m6 = "<" ascii
        $m7 = ">" ascii
    condition:
        $path and $arg and any of ($m1,$m2,$m3,$m4,$m5,$m6,$m7)
}
