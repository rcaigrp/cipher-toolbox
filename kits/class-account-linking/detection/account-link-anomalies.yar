// YARA rules — triage aid for the account-linking class.
// These match SOURCE/CONFIG bundles of auth libraries and app code that ENABLE implicit
// email auto-linking or weak verification handling. They are NOT vulnerability proofs:
// patched forks, tests, and commented examples will false-positive. Use to rank which
// repos/deploys to audit first. Defensive use only.

rule AuthLib_Implicit_Email_AutoLink_Enabled
{
    meta:
        description = "Auth config/manifest enabling email-based account auto-linking (key followed by true or an object)"
        author = "cipher"
        date = "2026-12-12"
        reference = "CVE-2026-53516 (Better Auth auto-link gate), CVE-2026-55216, CVE-2026-134312"
        severity = "high"
    strings:
        // one regex: an auto-link key, optional whitespace/colon/equals, then an enabled value
        $pat = /(accountLinking|account_linking|autoLink|auto_link|enableAutoLink|linkAccountsByEmail|allowAccountLinking|autoLinkExternalAccount|identity_matching|auto_link_by_email)\s*[:=]\s*(true|\{)/ nocase
        // a bare dependency name with no version pin is also worth triaging
        $dep1 = /"(better-auth|@better-auth\/[^"]+|@convex-dev\/auth|@authjs\/[^"]+|opennextjs-cloudflare)"/ ascii
    condition:
        $pat or any of ($dep*)
}

rule AuthLib_TrustsProviderVerifiedFlag_WithoutLocalCheck
{
    meta:
        description = "Code pattern: provider email_verified / verified flag used to gate account linking without a local emailVerified check"
        author = "cipher"
        date = "2026-12-12"
        reference = "CVE-2026-53516: provider-asserted email_verified accepted without local emailVerified"
        severity = "high"
    strings:
        $v1 = "email_verified" ascii
        $v2 = "emailVerified" ascii
        $v3 = "verified_email" ascii
        $v4 = "verifiedEmail" ascii
        $link = "linkAccount" ascii
        $findby = "findByEmail" ascii
        $findby2 = "find_by_email" ascii
    condition:
        any of ($v*) and (any of ($link, $findby, $findby2))
}

rule Verification_Code_Weak_Handling
{
    meta:
        description = "OTP / verification code handling with missing expiry, attempt-limit or rate-limit markers"
        author = "cipher"
        date = "2026-12-12"
        reference = "GHSA-hmvv-g278-4x95 (convex-dev/auth: weak randomness, no expiry/rate-limit -> takeover)"
        severity = "medium"
    strings:
        $code = /verification[_-]?code/ nocase
        $otp = /\b(otp|totp_code|magic_link)\b/ nocase
        $rand_weak = /Math\.random\(\)/ ascii
        $rand_weak2 = /random\.randint\(/ ascii
        $noexp = /expires?[A-Za-z_]*\s*[:=]\s*(null|None|0)\b/ ascii
    condition:
        any of ($code, $otp) and any of ($rand_weak, $rand_weak2, $noexp)
}
