rule IdentityBoundaryDelimJoinKeys
{
    meta:
        description = "Source smell: identity/scope/session keys built by joining caller-controlled variables with structural delimiters (class-wide variant hunting). Fake test samples only in kit tests/."
        author = "cipher (defensive)"
        date = "2026-12-12"
        reference = "kits/class-token-boundary/FORESIGHT.md"
    strings:
        // Python f-string join of two variables with ':' or '|'
        $py_fstring = /\{[a-zA-Z_][a-zA-Z0-9_]*\}[:|][a-zA-Z_]*\{[a-zA-Z_][a-zA-Z0-9_]*\}/
        // join() over delimiter string
        $py_join = /["'][:|&;]["']\s*\.join\(/
        // printf-style with delimiters
        $fmt = /"%[sd][:|&=;]%[sd]"/
        // Go/Java concatenation with delimiter literal
        $concat = /\+\s*["'][:|&;]["']\s*\+/
    condition:
        any of them
}
