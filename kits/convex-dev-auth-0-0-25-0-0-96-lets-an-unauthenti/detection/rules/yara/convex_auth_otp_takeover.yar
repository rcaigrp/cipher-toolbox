rule ConvexAuth_OTP_Takeover_Artifacts {
  meta:
    description = "Hunts Convex Auth verification-code / session artifacts on disk or in memory: the low-entropy rejection log line, Invalid verification code events, and auth session records. Defensive hunt aid for the GHSA-hmvv-g278-4x95 account-takeover class; match context (memory dump, log file, captured traffic) manually."
    author = "cipher (Ryan lab security beat)"
    date = "2026-12-12"
    reference = "https://github.com/advisories/GHSA-hmvv-g278-4x95"
    reference2 = "https://github.com/advisories/GHSA-jrf4-9rqv-jq54"
  strings:
    // The exact log line emitted by the 0.0.98+ fix when a short code is
    // redeemed without a bound identity.
    $low_entropy = "Low-entropy verification code used for provider"
    $invalid_code = "Invalid verification code" nocase
    $provider_tag = /verification code used for provider "[a-zA-Z0-9_-]+"/
  condition:
    any of them
}

rule ConvexAuth_Session_Artifacts {
  meta:
    description = "Hunts auth session-creation markers near auth function names, as found in Convex logs, app databases or heap dumps. Use with hunt.md correlation queries; a raw hit alone is not an incident."
    author = "cipher (Ryan lab security beat)"
    date = "2026-12-12"
  strings:
    $created_session = "created session" nocase
    $session_created = "session created" nocase
    $identity_created = "identity created" nocase
    $signin_fn = "auth:signIn"
    $verify_fn = "verificationCode" nocase
  condition:
    (any of ($created_session, $session_created, $identity_created)) and (any of ($signin_fn, $verify_fn))
}
