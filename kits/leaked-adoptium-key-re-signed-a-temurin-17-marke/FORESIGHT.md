# Foresight — the bug class behind the Adoptium/Temurin incident

The incident is not a memory-safety bug. It is three design/operational flaws
that combine, and the same three exist in most open-source release pipelines.

## The class, stated precisely

| # | Flaw | CWE (as mapped by Corgea) | Why it is a class, not an instance |
|---|---|---|---|
| 1 | **Secrets written to logs that others can read** — bot-pushed workflow steps printed CI secrets into *public* GitHub Actions logs (masking did not catch them) | CWE-532 (Insertion of Sensitive Information into Log File) | Any CI system where a job can echo, base64, or otherwise transform an env var into stdout. GitHub masks *known* secret values; anything derived (base64, split, hex) is not masked. |
| 2 | **Long-lived signing key reachable from build jobs** — the marketplace metadata signing key (`TEMURIN_RSA_PRIVATE`) lived in CI secrets | CWE-522 (Insufficiently Protected Credentials) | Every project that stores a GPG/RSA signing key, npm token, PyPI token, cosign key or package-repo upload login as a repo/org secret. A leaked bot token = the signing key. |
| 3 | **Over-privileged automation identities** — two bot accounts held GitHub, package-repo (apt/rpm/apk), Docker Hub **and** Azure reach | CWE-284 (Improper Access Control) | Bots that "just do releases" routinely get write to source + publish surfaces + cloud. One compromise = full release-chain compromise. |

Chain: bot account compromised → workflow pushed → secrets printed → attacker
holds signing key + repo upload logins + cloud creds → re-signed a marketplace
listing pointing at an outside host, pushed a Docker tag, planted a cron and
Jenkins-targeted payloads.

## Variant analysis — where else this exact pattern lives

Work through these questions for **every** project that ships artifacts you
trust:

1. **Who signs release metadata, and where does that key live?**
   Maven Central (GPG), PyPI (token or trusted publishing), npm (token or
   provenance), Homebrew taps, Snapcraft, Chrome Web Store, Windows
   Authenticode, Sigstore/cosign keys, marketplace/vendor listing feeds (the
   Java-marketplace-style JSON listings), firmware update feeds.
   *Red flag:* key in repo/org secrets, reachable from a general build job.
2. **Can a build job print an environment variable to a log anyone can read?**
   Public repos, public runners, artifacts uploaded to a public bucket,
   build logs retained with wide ACL. Test it: add a job step that echoes a
   *canary* secret and check whether your CI masks it — including when it is
   base64'd or chunked.
3. **Does one automation identity reach source + publish + cloud?**
   Enumerate what each release bot's token can do. If a bot can push code
   *and* publish artifacts, treat its compromise as a supply-chain incident.
4. **Are package repos separately signed, and is the upload login in CI?**
   apt repositories are only as trustworthy as the index+package signing; if
   the upload credential leaks, an attacker can add packages. Same for rpm/apk
   (`gpgcheck` must be on) and for containers (tag-based pulls are mutable).
5. **Does anything verify the artifact, or only the signature of the metadata?**
   Here the listing kept the official SHA-256, so a checksum-verifying client
   rejected a swapped file. Clients that trust "signature valid" and skip
   checksum/size comparison are the ones that would have been hit.
6. **Which internal endpoints are reachable from a build machine?**
   Jenkins `/scriptText` and the credentials API are remote-code-execution
   surfaces by design. The payloads here aimed at exactly those with a spoofed
   `Host:` header. Any Jenkins/CI controller reachable from a build network
   without auth or with leaked creds is the same exposure.

## Negative-day: what to watch for before an all-clear exists

As of this kit (24 Dec 2026, late PST) there is **no** confirmed all-clear:

- Watch the Adoptium news/status page and repository reviews for a statement
  that rotation *and* integrity checks are complete (THN noted no incident
  entry yet at time of writing).
- Watch for a published **new** marketplace/listing signing key fingerprint
  and for when `api.adoptium.net` comes back.
- Watch `adoptium/infrastructure` (issue #4634 is public) and the referenced
  advisory `GHSA-wwxf-734h-8m89` for public detail.
- Watch for silent fixes: new commits in Adoptium release repos that change
  workflow permissions, secret usage, or add verification steps; release notes
  mentioning credential rotation.
- Watch for reuse of the indicators (`*.dnslog.cn`, `78.47.239.97`,
  `probe654-test`) by other actors — probe-service domains are cheap to
  re-register, so a sighting is not proof of the same campaign.

## What to prepare NOW (before the all-clear, and after)

1. **Inventory JDK provenance.** Every host with a Java runtime: how did the
   JDK get there (Adoptium apt/rpm/apk repo, marketplace listing, api.adoptium.net
   download, Docker image, distro package, manual tarball)? `check_exposure.sh`
   in this kit answers this for one machine.
2. **Re-verify anything pulled 24 Dec** against the official checksum and GPG
   signature — not only the marketplace listing. Treat the signing key as
   exposed even though JDK archives carry separate signatures.
3. **Keep apt installs from packages.adoptium.net paused** until Adoptium
   confirms rotation *and* a completed repository review; the apt packages are
   not individually signed the way rpm/apk are. For rpm/zypper keep
   `gpgcheck=1` (`pkg_gpgcheck=1` on SUSE). `mitigate.sh` does this dry-run.
4. **Pin containers.** Digest-pin legacy `adoptopenjdk/*` images (mutable tags
   were pushed to during the window). Official `eclipse-temurin` images are
   built by Docker outside the leaked login's reach, per the reporting — pin
   those by digest anyway.
5. **Harden CI (the real fix):**
   - Move signing to a KMS/HSM or an isolated signing service that general CI
     jobs cannot call; short-lived, scoped, audited signing requests.
   - Least-privilege release bots: a bot that builds should not be able to
     publish or reach cloud.
   - Split publish workflows from build workflows; publish with a narrowly
     scoped, human-approved (or environment-protected) job.
   - Add a CI self-test that asserts masking works for derived forms
     (base64/hex/split) of secrets, and fail the build on unmatched high-entropy
     stdout.
   - `setup-java`: `verify-signature: true` (v6) — note a failed check is only
     a warning by default, and a cached JDK is reused without rechecking, so
     use `force-download: true` for a fresh verified download once the API is
     back.
6. **Block the probe pattern at the network edge** for build runners and dev
   endpoints: `*.dnslog.cn` and friends (interactive-probe/exfil domains) are
   a good early signal on any build network. `mitigate.sh` adds the known host
   to `/etc/hosts` (dry-run by default); put the wildcard in your resolver/firewall.
7. **Patch the unrelated adoptium.net bug** while you are on it:
   **CVE-2026-93649** (open redirect / download-URL injection on the
   post-download page, CWE-494/601, CVSS 7.5, fixed 2026-09-24 in commit
   `cbb53cf`). If you self-host or mirror adoptium.net, upgrade past that fix.
