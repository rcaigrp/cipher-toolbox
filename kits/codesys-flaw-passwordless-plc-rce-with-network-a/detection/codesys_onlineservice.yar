rule codesys_runtime_binary
{
    meta:
        description = "Detect CODESYS runtime binaries/artifacts for inventory (not an exploit detector)"
        author = "cipher"
        date = "2026-12-03"
    strings:
        $sig1 = "CODESYS" nocase
        $sig2 = "codesys.rt" nocase
        $sig3 = "CODESYS Runtime" nocase
    condition:
        any of them
}
