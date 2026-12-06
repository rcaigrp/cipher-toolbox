# Class: Fake/Impersonation App-Store & Download Pages (scam-to-malware)

## Pattern
Scam infrastructure impersonates official app stores / software download pages to trick users into downloading malicious APK/IPA/installers. The site looks legitimate; the payload is a Trojan/adware/stealer (e.g. finance-draining Trojans, casino scam pages, Roblox-themed malware in YouTube videos). Confirmed in the brief: CTM360 fake Google Play/App Store casino scam pages; 6,000+ malicious sites posing as Google/Play-class stores; Hackers used 820 YouTube videos to spread Roblox-themed malware.

## Why more is coming
- AI lowers the cost of scam-page lures (deepfake/AI phishing); vibe-hacking lowers the bar for tinkerers.
- Stores/search pages are easy to clone; detection is reactive (after abuse reports).
- Scammers profit from trust in the brand domain, so impersonation scales with traffic.

## Variant analysis (who else is likely)
- Any high-trust brand with a popular app/store: official store logos, download pages ("download our app"), app update flows.
- Search-ad/YouTube/GEO-style lures leading to fake download pages.
- Confidence: high that the class persists and grows; exact impersonated brands are unknown/unconfirmed.

## Early-warning signs
- Search results/ads pointing to look-alike domains; newly registered domains with legitimate-brand keywords; video lures with "download the official app" CTAs; reports of "your app was updated/removed - re-download" pages.
- No CVE exists; monitor abuse.ch, brand-protection services, scam-domain feeds.

## What to do NOW
- Validate downloads only from official stores or signed installers; never from search ads or video lures.
- Block/monitor look-alike TLDs and brand+download phrases in DNS/web proxy logs.
- Canary: check own brand's look-alikes; monitor CTM360/Brandefense-style feeds.
- Enforce app install attestation; report lures; user awareness.

## Detection ideas (behaviour, not CVE)
- YARA/Suricata: match suspicious tags/strings in downloaded payloads and URLs; hunt for look-alike domains.
- Read-only check script below flags domains with suspicious lexical features (brand substring + "download/update", suspicious TLDs, long hyphenated labels).
