rule OpenAPI_Gen_Unescaped_PathPattern_Injection
{
  meta:
    description = "Flags generated JS containing suspicious unescaped pathPattern interpolation"
    reference = "https://github.com/SAP/cloud-sdk-js/security/advisories/GHSA-8h93-fq5g-cghx"
    date = "2026-12-07"
  strings:
    $p1 = /pathPattern[^=]*=[^;]*\$\{/
    $p2 = "pathPattern"
    $p3 = "eval"
    $p4 = "child_process"
    $p5 = "process.env"
    $p6 = "Function("
    $p7 = /operation\.pathPattern[^;]*\+/
  condition: $p1 or $p7 or ($p2 and any of ($p3,$p4,$p5,$p6))
}
