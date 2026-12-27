// Compression-oracle (BREACH/CRIME) source-pattern detector.
//
// Finds the CODE COMPOSITION that creates a compression oracle: a stable
// secret value (CSRF token, session id, API key) cached/memoised AND written
// into a rendered response, in codebases that also enable compression.
//
// Defensive: scan your own repos and vendor trees. No exploit content.
// Anchored on CVE-2026-15747 (Mojolicious _csrf_token cache) and
// CVE-2026-160301 (Catalyst::Plugin::CSRFToken csrf_token cache).
//
// Tested with YARA 4.5.2 (see tests/test_kit.py).


rule compression_oracle_stable_secret_in_response
{
    meta:
        description = "Cached/stable token or session value written into a rendered response (BREACH precondition)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-27"
        reference_1 = "https://www.openwall.com/lists/oss-security/2026-07-14-16"
        reference_2 = "https://www.openwall.com/lists/oss-security/2026-12-26-5"
        cwe = "CWE-204,CWE-352"
    strings:
        $secret_name = /(csrf|xsrf|authenticity|anti[_-]?forgery|session[_-]?id|api[_-]?key|access[_-]?token)/ nocase
        $cached = /(cache|memo|lru|per_session|singleton|_cached|stable)/ nocase
        $rendered = /(render|template|response|set_cookie|csrf_token|csrf_field|authenticity_token|hidden_field|embed)/ nocase
        $compressed = /(gzip|deflate|brotli|Content-Encoding|Accept-Encoding|compress)/ nocase
    condition:
        // secret name + rendered sink + cached/stable value + compression
        // mention in the same file. Weakest-signal rule: a lead generator for
        // manual review, not an alarm.
        #secret_name > 0 and #rendered > 0 and #cached > 0 and #compressed > 0
}

rule compression_oracle_framework_token_helper
{
    meta:
        description = "Token helper that returns the same value on every call, with no per-render randomness (confirmed CVE mechanism)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-27"
        cwe = "CWE-204,CWE-352"
    strings:
        $fn = /def\s+(csrf_token|_csrf_token|csrf_field|_csrf_field|authenticity_token|generate_csrf|anti_forgery_token)\b/
        $stable = /(return|cached|session\[|store)/
        $random = /(random|nonce|secrets|urandom|SecureRandom|rand_bytes|token_urlsafe|token_hex)/
    condition:
        $fn and $stable and not $random
}