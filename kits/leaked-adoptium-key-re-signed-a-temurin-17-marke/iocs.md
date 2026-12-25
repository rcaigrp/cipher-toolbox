# Indicators (Adoptium / Eclipse Temurin CI compromise, 24 Dec 2026)

Everything below comes from the public reporting listed at the bottom of this
file plus the CVE record for the unrelated adoptium.net bug. Nothing here is a
hash of a known-malicious Temurin artifact — no researcher reported a released
Temurin file changing.

## Confidence key
- **S** = quoted directly in SafeDep / StepSecurity / Corgea write-ups or THN
- **V** = verified by me in a primary source I opened (GitHub issue, NVD)

| # | Indicator | Type | Value | Source |
|---|---|---|---|---|
| 1 | C2/exfil probe domain | DNS / HTTP | `93ymtz.dnslog[.]cn` (defang: `93ymtz.dnslog[.]cn`) | S |
| 2 | Probe URL path | HTTP URI | `/probe957-cc47de5a0092` | S |
| 3 | Parent domain (probe service) | DNS | `dnslog[.]cn` — block on build runners + dev endpoints | S |
| 4 | C2-ish host in payloads | IPv4 | `78.47.239.97` | S |
| 5 | Spoofed Host header | HTTP header | `Host: ci.adoptium.net` sent to `78.47.239.97` | S |
| 6 | Target endpoint on that host | HTTP URI | Jenkins `/scriptText` and the Jenkins credentials API | S |
| 7 | Docker tag pushed to legacy image | Docker tag | `probe654-test` on `adoptopenjdk/centos7_build_image` | S |
| 8 | Digest of that image (partial, as quoted) | Docker digest | `sha256:a624241ad6cf...` (only the first 16 hex chars are quoted in the reporting — do not treat as a full digest) | S |
| 9 | Leaked secret name | Env/secret name | `TEMURIN_RSA_PRIVATE` (Temurin marketplace metadata signing key) | S |
| 10 | Leaked credential set | Credentials | packages.adoptium.net apt/rpm/apk upload login; Docker Hub login `adoptopenjdkuser`; Azure creds reaching Adoptium's subscription; Jenkins code-signing (GPG) machine login path | S |
| 11 | Compromised bot accounts | GitHub actors | `adoptium-bot`, `eclipse-temurin-bot` | S |
| 12 | Activity window | Time | 12:51–16:03 UTC, 24 Dec 2026 (bot pushes); payloads reverted 16:02 UTC; Adoptium public statement 19:10 UTC 24 Dec | S |
| 13 | Artifact to re-verify | File name | `OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz` (JDK 17.0.21.1+2 Linux x64) — the listing that was re-signed; the listing kept the **official** SHA-256, so a checksum-verifying client rejects a swapped file | S |
| 14 | Repositories touched by bot pushes | GitHub repos | `infrastructure`, `installer`, `containers`, `marketplace-data`, `temurin-vdr-generator`, `adoptium.net`, `adoptium`, `aqa-tests`, `api.adoptium.net`, `ci-jenkins-pipelines` | S |
| 15 | Commits named in the research | Git SHAs | `04da77a6` (marketplace link change), `6b680e2e` (5-minute cron added to `jdk17u-linux-x64-temurin`), `f19c8331` / `1fe39765` (Jenkins payload pushes), `08c8e89` (revert), `c4876e1` (Azure token print attempt, per issue #4634) | S / V(15 = c4876e1) |
| 16 | Project advisory / issue | URL | https://github.com/adoptium/infrastructure/issues/4634 ("Potential security incident: eclipse-temurin-bot account may be compromised"), referencing private advisory `GHSA-wwxf-734h-8m89` | V |
| 17 | Adoptium API status | Service | `api.adoptium.net` offline as a precaution (Adoptium statement 19:10 UTC 24 Dec). No restoration timeline confirmed | S |
| 18 | Unrelated bug in the same project | CVE | **CVE-2026-93649** — open redirect / download-URL injection on the adoptium.net post-download page (`/[locale]/download`, `link` query param), CWE-494 + CWE-601, CVSS 7.5 HIGH (NVD), status "Awaiting Analysis", not in CISA KEV. Affected: builds from commit `0b24ea1` (2025-06-18) up to fix commit `cbb53cf` (2026-09-24). **Not part of the signing-key incident** | V (NVD) |

## Explicitly NOT established (do not report as fact)
- Whether the marketplace ever **served** the altered Temurin 17 listing to users.
- Whether any Temurin release archive, package-repo index or official Docker
  image changed content. SafeDep's checks found them unchanged as of
  ~18:20 UTC 24 Dec; repository review was not confirmed complete.
- Whether the day's activity was an authorised test or a real intrusion.
- No CVE exists for the signing-key incident (Corgea: "CVE: Not assigned").
  Do not cite a CVE id for this incident.
- Full SHA-256 of the re-signed listing, or the payload source code — the
  researchers quote commits, not full bodies.

## Sources read directly for this kit (2026-12-24/25 reporting)
- SafeDep — https://safedep.io/blog/adoptium-ci-secrets
- StepSecurity — https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin
- Corgea — https://corgea.com/research/adoptium-temurin-bot-accounts-ci-secrets-marketplace-signing-key-december-2026
- The Hacker News (25 Dec 2026) — https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html
- adoptium/infrastructure issue #4634 (GitHub)
- NVD record for CVE-2026-93649 (checked with the lab CVE tool)
