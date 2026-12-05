rule quest_generic_probe_heuristic
{
  meta:
    description = "Heuristic: requests/files mentioning quest with suspicious payloads. Not a confirmed signature."
    author = "cipher"
    date = "2026-12-04"
  strings:
    $q = "quest" nocase wide
    $b1 = "../"
    $b2 = "<script" nocase
    $b3 = "union select" nocase
    $b4 = "..\\"
  condition:
    $q and any of ($b1,$b2,$b3,$b4)
}
