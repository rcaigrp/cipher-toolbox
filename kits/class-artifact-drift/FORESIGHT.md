# Foresight -- the artifact-drift class

**Class:** security state exists (a patch, a fixed build, a rotated artifact) but
your inventory and your running estate cannot see it. The bytes are fixed; the
*record* is not, and the *process* is not.

Covered here: D1 distro suite skew, D2 installed-but-not-loaded (patch on disk,
old code running), D3 floating-tag / digest drift in containers, D4 components
with no package or lockfile owner at all.

## Why this pattern, and why more of it is coming

The material on this beat is dominated by cases where **the fix and the estate
disagree**, not by exotic bugs:

- **wolfSSL <= 5.9.4** client-certificate authentication bypasses and OOB writes,
  patched **without CVE ids** ("Researcher Finds 3 wolfSSL Client Certificate
  Bypasses, All Patched With No CVEs to Track"; oss-security thread). A CVE-fed
  scanner is structurally blind: no id to query, and if the library is statically
  linked or vendored, no package record either. That is D2 + D4 in one.
- **Anacron backdoor** (Google: Linux backdoor in upstream anacron since Dec 2025,
  shipped in Debian/Ubuntu/Kali packages; ~10 thread replies over days). Upstream
  package trust is the inventory's foundation; when the *upstream* is compromised,
  every downstream record is wrong in a different way -- and the distribution
  mix problem (D1) makes "which anacron do I even have?" a real question.
- **Adminer pre-auth RCE fixed, but the official Docker image still ships the
  vulnerable version.** This is D3 in its purest form: the advisory says fixed,
  the registry tag says `latest`, and the running container is an old digest.
- **Leaked Adoptium key signing a Temurin 17 Marketplace listing with an altered
  download URL** -- same shape one level up: the artifact your estate pulled is
  not the artifact the vendor shipped, and the record that would prove it (the
  signature, pinned) was the broken part.
- **MIME-Lite < 3.039 (4 CVEs), Email-MIME < 1.955 (11 CVEs), Email-MIME-ContentType
  < 1.029 (2), MooX-Cmd (2), Net-Netmask (13), Catalyst::Plugin::CSRFToken** --
  Perl CPAN modules typically installed outside the distro package DB, i.e. D4.
  A CVE feed keyed on `dpkg`/`rpm` never sees them.
- **Apache MINA SSHD: 6 issues (pre-auth OOM, gssapi-with-mic auth step missing,
  SFTP handle leak, SCP memory exhaustion, multiple service requests, improper
  client-side auth).** Java libraries are usually vendored as jars inside apps:
  no package owner, no lockfile, and the app is restarted when someone remembers
  to. D4 + D2.
- **The wall of bare high-CSS CVE ids** (CVE-2026-160131, -160189/190/191,
  -160205, -160222, -160227, -160235, -160301, -160414/415, all 9.1-9.9) with no
  product in the feed. That is a signal in itself: volume is outpacing the ability
  of any team to map ids to *what is actually running*. The bottleneck is not
  finding CVEs, it is knowing which of your bytes each id describes.

The common thread: **inventory ≠ disk ≠ running ≠ upstream**. Every one of those
four can be right about a different thing at the same time. Teams instrument the
first and assume the last three.

## Variant analysis -- what is likely next (with confidence)

| Where | Prediction | Confidence |
|---|---|---|
| Any distro with backports/security suites and mixed hosts (D1) | Advisories say "affects Debian 13" while the box runs a Debian 12 package from a trixie repo; teams mis-triage in both directions. Already demonstrated on this very lab host (51 + 37 packages skewed across bookworm/trixie, found by `drift_check.py`). | High -- observed locally |
| Crypto/TLS libraries shipped statically or vendored (wolfSSL, OpenSSL, mbedTLS, BoringSSL forks in products) | Fixes land upstream with no CVE and no package bump; appliances/embedded products carry the old bytes for months. The wolfSSL no-CVE patches are the template. | High |
| Vendor Docker images lagging their own advisories (Adminer is the worked example) | Next: any popular self-hosted app whose official image is rebuilt on a slow cadence. The digest your estate runs is silently older than the fix. | High |
| Signed artifacts where the key, not the artifact, is the weak link (Adoptium/Temurin) | Any marketplace/store listing signed with a long-lived key and no pinning on the consumer side. Expect "listing says X, bytes were Y" incidents. | Medium-high |
| Upstream-package compromise propagating through distros (anacron) | A second upstream backdoor in a low-visibility utility cron/logrotate/anacron-adjacent package. Distro maintainers inherit the trust problem. | Medium |
| Language-ecosystem installs outside the package DB (Perl/CPAN, Python pip outside venv, Java jars, npm tarball URLs) | CVE feeds keep growing (this beat: 20+ Perl CVEs in two days) while the install method that would let you answer "am I affected" stays manual. | High |
| Windows-side analogue (unpatched Windows SMB flaw in the news) | Services that only pick up fixes on reboot; "patched but not rebooted for 47 days" is the same D2 with different vocabulary. | High |

## Early-warning signs to watch

1. **A vendor patch with no CVE id** (oss-security, GitHub security advisories
   without CVEs, release notes with a security sentence and no number). Treat as
   real, map it to your bytes by *version string*, not by id.
2. **Silent security fixes in changelogs**: "fixed an out-of-bounds write / auth
   bypass" with no advisory link. Diff vendor changelog pages weekly.
3. **Official container images not rebuilt** after a vendor advisory (compare
   image build date to advisory date -- `docker inspect` creation timestamp).
4. **Marketplace/store listings whose signature or URL changed** (Adoptium case):
   watch for key rotation announcements and listing diffs.
5. **Mailing-list threads with many replies and no CVE** (the anacron thread ran
   ~10 replies): community attention without an id usually means "upstream is
   investigating trust", which is the slowest, nastiest class.
6. **Distribution suite churn** (Debian trixie/bookworm, Ubuntu LTS/HWE): after a
   release, run `drift_check.py` on every host; suite skew is near-guaranteed on
   long-lived boxes.

## What a team should do NOW, before there is a CVE

1. **Run the checker** (`drift_check.py --host`) on every Linux host; add
   `--expect NAME=VERSION` for anything security-critical. It is read-only.
2. **Pin digests, not tags.** Every deployment references `image@sha256:...`.
   A moving tag is a promise, a digest is a fact.
3. **Close the restart gap deliberately**: define which services restart on
   package upgrade (needrestart / policy), and *measure* the gap with hunt H1.
   "Patched 3 weeks ago, process running 40 days" is the metric that matters.
4. **Inventory by bytes, not by name**: for every host, record installed version
   *and* the suite/repo it came from, plus a list of unowned binaries (hunt H3/H4).
5. **Watch primary sources, not just CVE feeds**: oss-security, vendor release
   notes, and silent-fix changelogs. A CVE-fed process missed all three wolfSSL
   bypasses.
6. **Verify signatures at the consumer**: pin the signing key/fingerprint for
   whatever you download (JDKs, agents, installers). The Adoptium case was a
   *listing* compromise, not a build compromise.
7. **Ask the inventory questions**: Which of our running processes have no
   package owner? Which containers run a digest newer than our last scan? Which
   hosts mix suites? If you cannot answer in minutes, you have the class.
