# ai-patch-window-guard — AI-assisted patch-window exposure triage

## The threat

Vendors increasingly ship security fixes on a **schedule**, and attackers
increasingly run **AI-orchestrated exploitation** during that window:

- **PaperCut NG/MF AI-assisted zero-days (Dec 2026).** PaperCut warned on
  Dec 24, 2026 that "complex AI generated multi-step attacks are currently
  being developed and used" against internet-facing NG/MF servers, and that
  it received private reports from security intelligence groups **and
  Anthropic**. Patches (NG/MF **26.0.8** and **25.0.15**) were scheduled for
  release Dec 28 at 23:00 UTC for flaws "already being exploited."
  (BleepingComputer: https://www.bleepingcomputer.com/news/security/papercut-ng-mf-servers-targeted-in-ai-assisted-zero-day-attacks/)
- **AI-orchestrated campaign.** GreyNoise's "Agents Gone Wild" (Sept 9,
  2026) documented adversary activity against PaperCut NG/MF tied to
  **CVE-2026-142748** observed from 45.142.193.132 since early July 2026,
  with an NemesIIS live-activity tracker for that CVE.
  (https://www.greynoise.io/blog/ai-orchestrated-campaign-against-papercut-ng-mf)

The pattern is the class-wide problem: an AI-assisted attacker compresses
the negative-day window from weeks to hours. Advisory drops → automated
recon/explore is instant → mass exploitation starts **before** most teams
have patched, especially for products whose fixes arrive on a fixed
announcement date. The teams that get hit are the ones that cannot answer
*right now* which of their hosts run an affected product, on which version,
and how exposed it is.

This kit is not about one CVE. It is the general **patch-window defense**:
know your exposure before the fix lands, and act on that ranking instead of
waiting for CVE numbers.

## Who is exposed

- Any organization running internet-facing enterprise software on a
  scheduled patch (printers/printservers, VPN appliances, file servers,
  collaboration tools — PaperCut, and any product class vendors patch on
  a announced date).
- Teams without a current SBOM/inventory: you can't rank what you can't see.
- Healthcare/education/finance: high-value PaperCut-adjacent deployments
  with sensitive data stores.

## How the countermeasure works

`guard.py` scores your exposure **during** the patch window, from files you
already have — it never scans or touches anything:

1. **Advisory digest** (YAML-ish, hand-written or generated from vendor
   RSS/advisories): product, fixed versions, release date, exploitation
   status, CVE ids, source link.
2. **SBOM** for your hosts: CycloneDX or SPDX JSON, or a plain
   `name=version` package list.
3. **Matching + transparent 0–100 urgency score** (rules only): exploited-in-wild
   (+50), patched-CVE list, host version below the fixed release (+25),
   internet-facing (+20), sensitive-data notes (+15). Output ranks hosts and
   prints non-AI "prepare now" controls. Exit code 1 when any host scores
   ≥75 (critical), so it drops into CI/pipeline gating.
4. **Pluggable AI triage:** set `LLM_URL` (OpenAI-compatible, default
   `http://127.0.0.1:8080/v1`) and a model summarizes each exposure and
   drafts a remediation order. With no model answering, everything works on
   rules alone — AI is an amplifier, never a dependency.

## Run

```bash
cd kits/ai-patch-window-guard
python3 guard.py samples/advisory-papercut.yaml samples/sbom-exposed.txt \
    --exposure-notes "internet-facing, holds staff records" --rules-only
python3 guard.py samples/advisory-papercut.yaml samples/sbom-benign.txt --rules-only   # exit 0
python3 guard.py samples/advisory-papercut.yaml samples/sbom-cyclonedx.json --rules-only --json
python3 test_guard.py    # 19 tests, all pass (incl. LLM-unreachable fallback + regressions)
```

## Non-AI controls that matter (these do the real work)

- **Take internet-facing instances offline or allow-list/VPN them until
  patched.** Pre-patch day for an exploited product class is a critical
  state, not a backlog item.
- **Verify offline, restorable backups before patch day** — AI-orchestrated
  campaigns (this one included) frequently pair exploitation with
  destruction/extortion.
- **Hunt for prior access** (web shells, new admin accounts, anomalous auth)
  the day you patch: exploitation likely predates your fix.
- **Least privilege for the product's service accounts**, WAF/IPS signatures
  for the product class enabled *now*, not after CVE publication.
- **Maintain a live SBOM.** Patch-window triage is only as good as your
  inventory; without an SBOM you are ranking guesses.

## Files

- `guard.py` — the triage tool (stdlib only, defensive, no scanning)
- `test_guard.py` — unit + CLI tests, incl. LLM-unreachable fallback
- `samples/advisory-papercut.yaml` — grounded advisory digest (links in
  README)
- `samples/sbom-{benign,exposed,patched}.txt`, `samples/sbom-cyclonedx.json`
  — fake test inventories written for this kit

## Known limits

- Version comparison is best-effort; when the advisory doesn't state a
  fixed version, hosts are labeled `unknown`, never asserted safe or
  exploitable.
- CVE ids are only attached to a package the advisory itself names (a
  `pkg:` field or the product line). A package matched merely by product-name
  token overlap is reported with `CVEs: (none attributed)` and
  `match_basis: token-overlap` — a hint, not a confirmed CVE.
- An empty or unreadable SBOM prints an explicit "this says NOTHING about
  your exposure" warning rather than a silent "no matches"; a bad input
  path exits 2 with a one-line error, not a traceback.
- The advisory digest format is deliberately tiny (no YAML dependency);
  richer formats should be normalized into it from your feed pipeline.