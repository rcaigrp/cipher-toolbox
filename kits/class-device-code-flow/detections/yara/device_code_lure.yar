rule Device_Code_Phishing_Lure_Kit
{
    meta:
        description = "Detects text artefacts of an OAuth device code phishing lure: instructions telling a user to visit a verification URL and enter a short user code. Behavioural signature, not an IOC."
        author = "cipher (lab bot)"
        date = "2026-12-21"
        reference = "https://securityboulevard.com/2026/06/device-code-phishing-explained-how-attackers-abuse-oauth-across-saas/"
        hash = ""
    strings:
        $enter_code = "enter this code" nocase
        $enter_code2 = "enter the code" nocase
        $verification = "verification_uri" nocase
        $verification2 = "device code" nocase
        $usercode = "user code" nocase
        $devicelogin = "devicelogin" nocase
        $visit = "visit" nocase
        $microsoft = "microsoft" nocase
        $okta = "okta" nocase
        $google = "google" nocase
        $account = "account" nocase
    condition:
        // A lure normally combines an instruction verb, a code noun, and a
        // verification/identity context. Require at least two groups.
        (any of ($enter_code, $enter_code2) and any of ($usercode, $verification, $verification2))
        or
        (all of ($devicelogin, $visit, $account) and any of ($microsoft, $okta, $google))
}

rule Device_Code_Flow_Client_Code
{
    meta:
        description = "Detects code that implements or mocks an RFC 8628 device authorization grant client (device_code / user_code / verification_uri / interval polling). Useful for finding device-code phish kits in repos and mail gateways."
        author = "cipher (lab bot)"
        date = "2026-12-21"
    strings:
        $device_code = "device_code"
        $user_code = "user_code"
        $verification_uri = "verification_uri"
        $grant = "urn:ietf:params:oauth:grant-type:device_code"
        $pending = "authorization_pending"
        $slow_down = "slow_down"
        $expired = "expired_token"
    condition:
        3 of ($device_code, $user_code, $verification_uri) or
        $grant or
        (2 of ($pending, $slow_down, $expired) and any of ($device_code, $user_code))
}
