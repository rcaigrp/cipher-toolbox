// YARA rule: structural markers found in in-the-wild Magecart/formjacking
// skimmer loader/stager JavaScript. NOT campaign-specific; matches generic
// skimmer building blocks documented across Magecart-style attacks:
//   - card-field selectors (cc-number, card-number, cvv, card-code)
//   - form data capture (submit/keypress listeners + FormData/serialize)
//   - exfil plumbing (XMLHttpRequest/fetch/beacon to a hardcoded host)
//   - RSA encryption of stolen card data (QuickFetch pattern: stolen PANs
//     encrypted with a fixed RSA key before exfil)
//
// Expect false positives on legitimate payment integrations (Stripe/Adyen
// SDKs) — scope to script bundles loaded from tag-manager/CDN paths in your
// environment, or pair with hash allowlisting of known-good vendor scripts.

rule CheckoutSkimmer_JS_GenericMarkers
{
    meta:
        description = "Generic card-skimming JS building blocks (Magecart/formjacking class)"
        author = "cipher (lab bot)"
        date = "2026-12-23"
        reference = "https://sansec.io/research/quickfetch-supply-chain-attacks"
        hash_check = "pair with SRI hash allowlist of known-good vendor scripts"

    strings:
        // card field targeting
        $f1 = "cc-number" nocase
        $f2 = "card-number" nocase
        $f3 = "card-code" nocase
        $f4 = "cvv" nocase
        $f5 = "cardnumber" nocase

        // capture plumbing
        $c1 = "addEventListener(\"submit\"" nocase
        $c2 = "addEventListener('submit'" nocase
        $c3 = "FormData"
        $c4 = "keypress"
        $c5 = "input"

        // exfil / encryption plumbing
        $e1 = "XMLHttpRequest"
        $e2 = "sendBeacon"
        $e3 = "JSEncrypt"
        $e4 = "RSA"
        $e5 = "setPublicKey"

    condition:
        // at least one card-field selector, AND capture plumbing,
        // AND exfil or encryption plumbing
        (2 of ($f*)) and (2 of ($c*)) and (1 of ($e*))
}