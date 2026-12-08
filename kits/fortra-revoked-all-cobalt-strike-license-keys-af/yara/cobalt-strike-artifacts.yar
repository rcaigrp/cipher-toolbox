rule CobaltStrikeArtifacts {
  meta:
    description = "Detects files bearing Cobalt Strike-typical artifact markers"
    reference = "defensive kit: fortra-revoked-all-cobalt-strike-license-keys-af"
  strings:
    $a = "cobaltstrike" nocase
    $b = "teamserver" nocase
    $c = ".cobaltstrike" nocase
    $d = "cs_license" nocase
  condition:
    any of them
}
