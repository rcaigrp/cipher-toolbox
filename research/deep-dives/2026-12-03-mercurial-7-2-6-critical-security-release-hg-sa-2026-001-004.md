<!-- dive, 2026-12-03 07:56 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Mercurial 7.2.6 critical security release (HG-SA-2026-001..004)**

**What it is**
Mercurial 7.2.6 fixes four high-impact vulnerabilities that chain together. Raphaël Gomès (oss-security, Dec 03 2026) states that, combined, they allow arbitrary code execution on clients and remote code execution on servers. No CVE ids are assigned yet; the items are tracked as HG-SA-2026-001 through 004:
- HG-SA-2026-001 (all versions): changesets containing `.hg/` paths or writing through symlinks can be exported/exchanged → configuration injection or writes outside the working copy, via `hg archive` and other commands.
- HG-SA-2026-002 (7.1–7.2.5): integrity check bypass through cache poisoning — a crafted bundle can make Mercurial use non-validated content in the same process (e.g. `hg clone`, `hg pull -u`).
- HG-SA-2026-003 (2.6–7.2.5): writing through a symlink during a parallel update — a race in symlink auditing of parallel workers, reliably exploitable via a malicious changeset.
- HG-SA-2026-004 (all versions, Windows included): configuration injection through a malformed `.hgsub` — line breaks in subrepository URLs inject configuration into background-created repositories, from operations as simple as `hg log --patch`, without checkout.

**Attack vector & preconditions**
- Client side: attacker-crafted repository, bundle, or clone bundle; user interacts by cloning, pulling, unbundling, or applying patches, or by running `hg archive`, `hg cat`, `hg diff` on revisions from an untrusted source. The maintainer states these combined with the server-side issues yield arbitrary code execution on clients.
- Server side: untrusted users with push access can bypass server-side validation, and seemingly read-only operations could execute arbitrary code — the material explicitly states remote code execution on servers is achievable, and that unpatched servers can relay malicious data to their users. No authentication details or exploit mechanics beyond this are given; the exact server-side trigger is not precisely specified in the material.
- Chainability: stated by the maintainer as the headline concern ("combined ... arbitrary code execution on clients and remote code execution on servers").

**Who is exposed**
Any Mercurial user who clones, pulls, unbundles, or patches from untrusted sources, plus self-hosted servers that accept untrusted pushes. Versions: 001/004 affect all versions; 002 spans 7.1–7.2.5; 003 spans 2.6–7.2.5; older series are not getting new upstream releases (backports offered to distributions on request).

**Exploitation status**
No CVE ids, no KEV listing, no in-the-wild exploitation or public PoC claims in the material. Status is early-disclosure with a patch available; exploitation is unconfirmed.

**Vendor / company response**
Mercurial 7.2.6 is announced as fixing the issues (Dec 03 2026 post, "as announced earlier this week"). The exact release date is not confirmed in the material — only that the release was announced earlier this week. No new upstream releases are planned for older series; backported patches offered to distributions on request. Release notes: https://mercurial-scm.org/news/2026/0009-release-7.2.6

**Detection**
Not supported by the material beyond behavioural signals. Reasonable class-level checks: `hg archive`/`hg cat`/`hg diff`/`hg log --patch`/`hg pull`/`hg clone`/`hg update` on repos or bundles from untrusted sources; unexpected writes outside the working copy; `.hgsub` files with embedded newlines or suspicious subrepository URLs; parallel-update symlink activity; pushes to self-hosted servers with unusual server-side operations.

**Mitigation & patching priority**
High. Upgrade to Mercurial 7.2.6 everywhere. Where upgrade is blocked, stop handling repos/bundles from untrusted sources and disable/restrict untrusted-push access on self-hosted servers. Request distribution backports for older series (002/003 affect 2.6–7.2.5 / 7.1–7.2.5).

**Researcher's take**
This is a serious chained client/server bug class, not a single gadget. The symlink-race and cache-poisoning issues (HG-SA-2026-002/003) suggest the same pattern likely lives elsewhere in the Mercurial codebase and in similar VCS/bundle-handling code: audit symlink checks in parallel workers, verify integrity before trusting cached content, and sanitize `.hgsub`/`.hg/`-style paths on export. Bug hunters should look at bundle parsing and subrepository configuration handling, and at similar symlink-audit race conditions in parallel-processing paths.
