#!/usr/bin/env python3
"""ai-patch-window-guard — AI-assisted patch-window exposure triage.

Threat: vendors ship security fixes on a schedule (e.g. PaperCut NG/MF
26.0.8 / 25.0.15 released Dec 28 2026 for flaws "already being exploited"),
while AI-assisted attackers compress the negative-day window: advisory drops,
explore is automated within hours, and mass exploitation starts before most
teams have patched. This tool scores YOUR exposure during that window.

Inputs (all local files, nothing is executed):
  * advisory digest (YAML): known CVEs/IDs for a product + status + links
  * SBOM (CycloneDX or SPDX JSON, or a plain package list) for your hosts
  * optional exposure notes (internet-facing, sensitive data, ... )

Output: ranked JSON/text report of exposed products/CVEs with a
patch-window urgency score, plus non-AI mitigation suggestions.

The AI part is pluggable: set LLM_URL to an OpenAI-compatible endpoint
(default http://127.0.0.1:8080/v1) and it will summarize each exposure and
draft a plain-language remediation order. With no model answering, it works
on rules alone. Defensive only: reads files, never touches the network
except the configured local LLM endpoint, never scans.
"""

import argparse
import json
import os
import re
import sys
import urllib.request

DEFAULT_LLM_URL = "http://127.0.0.1:8080/v1"
LLM_MODEL = os.environ.get("LLM_MODEL", "local-model")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


# ---------------------------------------------------------------- advisory ---

def read_input(path):
    """Read a required input file as text."""
    with open(path, encoding="utf-8") as f:
        return f.read()


def parse_advisory(text):
    """Very small YAML-ish parser: no external deps.

    Format:
      product: PaperCut NG/MF
      fixed_in: "26.0.8, 25.0.15"
      released: "2026-12-28T23:00:00Z"
      exploited: true
      source: "https://..."
      cves:
        - id: CVE-2026-159443
          status: patched
          notes: optional
    """
    adv = {"product": None, "fixed_in": None, "released": None,
           "exploited": False, "source": None, "cves": []}
    cur = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = re.match(r"^cves:\s*$", line)
        if m:
            cur = None
            continue
        m = re.match(r"^\s*-\s+id:\s*(.+)$", line)
        if m:
            cur = {"id": m.group(1).strip(), "status": "unknown", "notes": ""}
            adv["cves"].append(cur)
            continue
        m = re.match(r"^\s{2,}(\w+):\s*(.*)$", line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).strip().strip('"')
            continue
        m = re.match(r"^(\w+):\s*(.*)$", line)
        if m:
            k, v = m.group(1), m.group(2).strip().strip('"')
            if k == "product":
                adv["product"] = v
            elif k == "cves":
                continue
            elif k in ("fixed_in", "released", "source", "notes"):
                adv[k] = v
            elif k == "exploited":
                adv["exploited"] = v.lower() in ("true", "yes", "1")
            continue
        # bare CVE id on its own line
        m = CVE_RE.search(line)
        if m:
            cur = {"id": m.group(0).upper(), "status": "unknown", "notes": ""}
            adv["cves"].append(cur)
    return adv


# -------------------------------------------------------------------- sbom ---

def parse_sbom(text):
    """Return list of {name, version}. Handles CycloneDX/SPDX JSON and
    plain 'name=version' or 'name==version' lines."""
    pkgs = []
    text = text.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return pkgs
        # CycloneDX
        for comp in data.get("components", []) or []:
            pkgs.append({"name": comp.get("name", ""),
                         "version": comp.get("version", "")})
        # SPDX
        for p in data.get("packages", []) or []:
            # SPDX 2.x keys the version as "versionInfo"; 1.x used "versionString".
            pkgs.append({"name": p.get("name", ""),
                         "version": p.get("versionInfo")
                         or p.get("versionString", "")})
        if pkgs:
            return pkgs
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([\w.+-]+)\s*==\s*([\w.+-]+)$", line)
        if not m:
            m = re.match(r"^([\w.+-]+)\s*=\s*([\w.+-]+)$", line)
        if m:
            pkgs.append({"name": m.group(1), "version": m.group(2)})
    return pkgs


# ------------------------------------------------------------- matching ---

def version_key(v):
    """Best-effort version tuple for comparison (defensive: never claim an
    exact fix version beyond what the advisory says)."""
    parts = re.split(r"[.\-+_]", v)
    out = []
    for p in parts:
        m = re.match(r"^(\d+)", p)
        out.append(int(m.group(1)) if m else 0)
    return tuple(out)


def match_advisory(adv, pkgs):
    """Match installed packages against an advisory.

    Returns (matches, unknowns). A match means: package name appears in the
    advisory product name (case-insensitive token overlap) OR the advisory
    lists the CVE with that package. Version comparison is advisory-only:
    if the advisory gives fixed_in versions we compare and label the host
    'below-fixed' vs 'at-or-above-fixed'; we never assert the host is
    exploitable."""
    prod_tokens = set(re.findall(r"[\w]+", (adv.get("product") or "").lower()))
    matches, unknowns = [], []
    cve_pkgs = {}
    for c in adv.get("cves", []):
        p = (c.get("pkg") or c.get("package") or "").lower()
        if p:
            cve_pkgs.setdefault(p, []).append(c["id"])
    for pkg in pkgs:
        name = (pkg.get("name") or "").lower()
        direct = cve_pkgs.get(name)
        overlap = prod_tokens and (prod_tokens & set(re.split(r"[^a-z0-9]+", name)))
        if not direct and not overlap and name not in (adv.get("product") or "").lower():
            continue
        named = name and name in (adv.get("product") or "").lower()
        entry = {
            "package": pkg.get("name"),
            "version": pkg.get("version"),
            # CVE ids are only attributed when the advisory itself names this
            # package (cve.pkg) or the product line; token overlap alone is a
            # hint, not confirmation.
            "cves": direct if direct else (
                [c["id"] for c in adv.get("cves", [])] if named else []),
            "match_basis": "cve-pkg" if direct else ("product-name" if named else "token-overlap"),
            "fixed_in": adv.get("fixed_in"),
            "version_status": "unknown",
        }
        if entry["fixed_in"] and entry["version"]:
            fixed = [f.strip() for f in entry["fixed_in"].split(",") if f.strip()]
            try:
                vk = version_key(entry["version"])
                fks = [version_key(f) for f in fixed]
                # A vendor may fix several release lines at once; a host is
                # below-fixed only if it is under the earliest fixed line, i.e.
                # under every one of them.
                entry["version_status"] = (
                    "at-or-above-fixed" if vk >= min(fks) else "below-fixed")
            except Exception:
                pass
        matches.append(entry)
    if not matches and not adv.get("cves"):
        unknowns.append(adv.get("product") or "?")
    return matches, unknowns


def score(match, adv, exposure_notes):
    """0-100 patch-window urgency score. Rules only; transparent."""
    score = 0
    if adv.get("exploited"):
        score += 50
    # Per-CVE urgency. The point of the score is to surface what you CANNOT fix yet,
    # so a CVE with no fix is the worst case, an exploited-but-patched one is next,
    # and an already-patched CVE is the mildest.
    for c in adv.get("cves", []):
        st = (c.get("status") or "").lower()
        if st in ("unpatched", "no-fix", "workaround"):
            score += 25
        elif st == "exploited":
            score += 25
        elif st == "patched":
            score += 10
    if match.get("version_status") == "below-fixed":
        score += 25
    elif match.get("version_status") == "unknown":
        score += 10
    notes = (exposure_notes or "").lower()
    if "internet-facing" in notes:
        score += 20
    if re.search(r"(pii|phi|payment|card|cvv|credentials?|secrets?)", notes):
        score += 15
    return min(score, 100)


# -------------------------------------------------------------------- llm ---

def llm_verdict(prompt, timeout=20):
    """Optional: ask an OpenAI-compatible endpoint. Never required."""
    url = os.environ.get("LLM_URL", DEFAULT_LLM_URL).rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": LLM_MODEL,
        "messages": [
            {"role": "system",
             "content": "You are a defensive security triage assistant. "
                        "Summarize exposure and draft a remediation order. "
                        "Do not produce exploit code."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }).encode()
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
        return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return None  # rules alone


# ------------------------------------------------------------------- main ---

def main(argv=None):
    ap = argparse.ArgumentParser(description="Patch-window exposure triage")
    ap.add_argument("advisory", help="advisory digest YAML-ish file")
    ap.add_argument("sbom", help="SBOM JSON (CycloneDX/SPDX) or package list")
    ap.add_argument("--exposure-notes", default="",
                    help="free text: internet-facing, sensitive data, ...")
    ap.add_argument("--rules-only", action="store_true",
                    help="skip the LLM even if LLM_URL is reachable")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    # Bad input paths are an operator error, not a traceback: a triage run that
    # died on a typo must not be mistaken for "nothing exposed".
    try:
        adv = parse_advisory(read_input(args.advisory))
        pkgs = parse_sbom(read_input(args.sbom))
    except (OSError, UnicodeDecodeError) as e:
        print(f"error: cannot read input: {e}", file=sys.stderr)
        return 2

    results = []
    matches, unknowns = match_advisory(adv, pkgs)
    for m in matches:
        s = score(m, adv, args.exposure_notes)
        m["urgency"] = s
        results.append(m)
    results.sort(key=lambda m: -m["urgency"])

    if args.json:
        print(json.dumps({"product": adv.get("product"),
                          "results": results,
                          "unknown": unknowns}, indent=2))
    else:
        print(f"Product: {adv.get('product')}")
        print(f"Fixed in: {adv.get('fixed_in')}  Released: {adv.get('released')}")
        print(f"Exploited in the wild: {adv.get('exploited')}")
        if results:
            print("\nEXPOSED HOSTS (ranked by patch-window urgency):")
            for m in results:
                cves = ", ".join(m["cves"]) if m["cves"] else "(none attributed)"
                print(f"  [{m['urgency']:>3}/100] {m['package']} {m['version'] or '(no version)'} "
                      f"({m['version_status']}) CVEs: {cves}")
        elif not pkgs:
            # A triage run with no inventory read says nothing about exposure; keep it
            # from looking like a clean bill of health.
            print("No packages parsed from the SBOM — inventory is empty or unreadable, "
                  "so this says NOTHING about your exposure.")
        else:
            print("No installed packages matched the advisory.")
        if unknowns:
            print(f"Unmatched advisories/products: {', '.join(unknowns)}")
        print("\nPrepare now (non-AI controls):")
        print("  * Treat internet-facing instances of this product as "
              "pre-patch critical: take them offline or restrict to an "
              "allow-list / VPN until patched.")
        print("  * Verify backups are offline and restorable before patch day.")
        print("  * Hunt for prior access (web shells, new admin accounts, "
              "unusual auth) — exploitation may predate your patch.")
        print("  * Enable vendor/OS telemetry and WAF signatures for this "
              "product class now, not after CVE publication.")

    if not args.rules_only:
        verdict_prompt = (
            f"Advisory product: {adv.get('product')}; exploited: "
            f"{adv.get('exploited')}; fixed in: {adv.get('fixed_in')}. "
            f"Ranked exposures: {json.dumps(results)} "
            f"Exposure notes: {args.exposure_notes}. "
            "Summarize the top exposure risk and the remediation order in "
            "3-5 bullet points.")
        verdict = llm_verdict(verdict_prompt)
        if verdict:
            print("\nLLM summary (rules take precedence):")
            print(verdict)
        else:
            print("\n(no LLM verdict — rules-only coverage)")

    return 1 if any(m["urgency"] >= 75 for m in results) else 0


if __name__ == "__main__":
    sys.exit(main())