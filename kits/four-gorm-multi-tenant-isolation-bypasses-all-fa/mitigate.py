#!/usr/bin/env python3
"""
mitigate.py -- DRY-RUN by default hardening/workaround staging for the Apache
Grails GORM multi-tenant isolation bypasses
(CVE-2026-113467 / -113634 / -113635 / -113636).

IMPORTANT: this script does NOT patch or edit a running application. The only
real fix is upgrading Grails to 7.0.18 / 7.1.8 / 7.2.5 / 8.0.1. This tool
stages the fix and hardening files into a staging directory so an operator can
review them and apply them deliberately:

  * version-bump: given a copied build file (build.gradle / pom.xml), prints
    or writes a proposed version change to a fixed release.
  * tenant hardening snippet: a Groovy config template enforcing
    deny-by-default tenant resolution (fail closed instead of fail open).
  * reverse-proxy snippet: nginx config rejecting Host headers that trigger
    the "DEFAULT"/dot-less hostname tenant path.

Usage:
  python3 mitigate.py --app-dir /path/to/app [--new-version 7.2.5]      # dry run
  python3 mitigate.py --app-dir /path/to/app --new-version 7.2.5 --apply

--apply only WRITES new files under <app-dir>/mitigation-staging/ (or the
--staging-dir you give). It never modifies existing files, never touches
services, and prints exactly what it did.

Exit codes: 0 = ok, 2 = usage error.
"""
import argparse
import os
import re
import sys
import datetime

FIXED_VERSIONS = {
    "7.0": "7.0.18",
    "7.1": "7.1.8",
    "7.2": "7.2.5",
    "8.0": "8.0.1",
}

TENANT_HARDENING = '''// Deny-by-default tenant resolution for Grails (mitigation staging file).
// CVE-2026-113467 / -113635: tenant ids "DEFAULT"/"default" and null resolver
// results were treated as "no tenant" -> filter disabled (fail-open).
// Wrap or replace your TenantResolver so any unresolved/ambiguous tenant FAILS.
// Review before use; this is a template, not a drop-in guarantee.

import grails.plugins.tenant.TenantResolver

class FailClosedTenantResolver implements TenantResolver {

    // Tenant id values that GORM (affected versions) treated as "no tenant".
    private static final Set<String> SENTINELS = ["DEFAULT", "default", "null", "all"] as Set

    String resolveTenantId(HttpServletRequest request) {
        // 1. Only accept a tenant from an explicit, validated source
        //    (your session/user object, a signed header, or the resolver you use).
        def raw = null // TODO: replace with your real resolution, e.g.
                       // request.getSession()?.getAttribute("tenantId")
        if (raw == null) {
            // 2. Fail CLOSED: reject the request instead of running unfiltered.
            response.sendError(403, "No tenant resolved for this request")
            return null   // combined with the 403 above; do not rely on null alone
        }
        String tenant = raw.toString()
        // 3. Reject sentinel values that collide with connection-source names.
        if (SENTINELS.contains(tenant)) {
            response.sendError(400, "Invalid tenant id")
            return null
        }
        // 4. Whitelist: only continue for known tenant ids.
        if (!knownTenant(tenant)) {
            response.sendError(400, "Unknown tenant")
            return null
        }
        return tenant
    }

    private boolean knownTenant(String t) {
        // TODO: check against your tenant table / cache. Must be explicit.
        return false
    }
}
'''

NGINX_SNIPPET = '''# Mitigation staging: reject Host headers that reach the vulnerable tenant
# resolution paths (CVE-2026-113467). Put inside your server{} block for the
# multi-tenant Grails app, after reviewing that your tenant scheme does not
# legitimately use "DEFAULT.*" or single-label hostnames.

# 1. Reject Host "DEFAULT.<domain>" / "default.<domain>" (case-insensitive
#    in nginx regex via the optional (?i) flag usage below).
if ($host ~* "^default\\.") {
    return 403;
}

# 2. Reject single-label (dot-less) Hostnames, which SubDomainTenantResolver
#    apps may treat specially. Adjust if internal single-label DNS is required.
if ($host !~* "\\.[a-z]{2,}$" && $host != "localhost") {
    return 403;
}

# 3. Defense in depth: only forward requests whose Host matches your
#    tenant domains explicitly.
# if ($host !~* "^(tenant-a|tenant-b|www)\\.example\\.com$") { return 403; }
'''

BUILD_FILE_CANDIDATES = ["build.gradle", "build.gradle.kts", "pom.xml"]
GRADLE_VER = re.compile(r"""(grails(?:Version)?["']?\s*[:=]\s*["']?)(\d+\.\d+\.\d+(?:-[\w.]+)?)""")
MAVEN_VER = re.compile(r"""(<grails\.version>)([^<]+)(</grails\.version>)""")
MAVEN_PLUGIN = re.compile(r"""(<groupId>org\.grails[^<]*</groupId>\s*<artifactId>[^<]+</artifactId>\s*<version>)([^<]+)(</version>)""")
# gradle plugin coords in comments, e.g. "org.grails:grails-plugin:7.0.17"
GRADLE_COORDS = re.compile(r"""(org\.grails:[\w.-]+:)(\d+\.\d+\.\d+(?:-[\w.]+)?)""")


def suggest_target(current_series):
    for series, fixed in FIXED_VERSIONS.items():
        if current_series.startswith(series + "."):
            return fixed
    return None


def plan(app_dir, new_version, staging_dir):
    """Return a list of (action_description, [lines]) for the operator."""
    plan_out = []

    # 1. Version bump in a copy of the build file.
    build_files = [os.path.join(app_dir, b) for b in BUILD_FILE_CANDIDATES
                   if os.path.isfile(os.path.join(app_dir, b))]
    if not build_files:
        plan_out.append((f"WARNING: no build file ({'/'.join(BUILD_FILE_CANDIDATES)}) found in {app_dir}; "
                         "cannot propose a version bump. Locate the Grails version in your build tooling.", []))
    else:
        for bf in build_files:
            with open(bf, "r", errors="ignore") as fh:
                text = fh.read()
            current = None
            m = GRADLE_VER.search(text) or MAVEN_VER.search(text)
            if m:
                current = m.group(2) if bf.endswith(".gradle") or not bf.endswith("pom.xml") else m.group(2)
            target = new_version or (suggest_target(current.split("-")[0]) if current else None)
            if not current:
                plan_out.append((f"no Grails version string found in {bf} (may be managed elsewhere)", []))
                continue
            if not target:
                plan_out.append((f"cannot map current version {current} to a fixed release; "
                                 f"pass --new-version explicitly", []))
                continue
            new_text = GRADLE_VER.sub(lambda mm: mm.group(1) + target, text)
            new_text = MAVEN_VER.sub(lambda mm: mm.group(1) + target + mm.group(3), new_text)
            new_text = MAVEN_PLUGIN.sub(lambda mm: mm.group(1) + target + mm.group(4), new_text)
            new_text = GRADLE_COORDS.sub(lambda mm: mm.group(1) + target, new_text)
            plan_out.append((f"version bump in {bf}: {current} -> {target} "
                             f"(staged as mitigation-staging/{os.path.basename(bf)})", list(new_text.splitlines())))

    # 2. Tenant hardening template.
    plan_out.append((f"write tenant hardening template -> mitigation-staging/FailClosedTenantResolver.groovy",
                     TENANT_HARDENING.splitlines()))
    # 3. Reverse proxy snippet.
    plan_out.append((f"write reverse-proxy Host-header rejection snippet -> mitigation-staging/nginx-host-reject.conf",
                     NGINX_SNIPPET.splitlines()))

    plan_out.append((
        "REMEMBER: these are workarounds/hardening only. The fix is upgrading Grails to "
        "7.0.18 / 7.1.8 / 7.2.5 / 8.0.1 (verify availability at upgrade time), then running the "
        "canary-tenant verification in hunt.md.", []))
    return plan_out


def main():
    ap = argparse.ArgumentParser(description="DRY-RUN mitigation stager for the GORM tenant bypass CVEs.")
    ap.add_argument("--app-dir", required=True, help="root of a copied/staging checkout of the Grails app (never a live prod tree)")
    ap.add_argument("--new-version", help="force target Grails version (else derived from current)")
    ap.add_argument("--staging-dir", help="where to write staged files (default: <app-dir>/mitigation-staging)")
    ap.add_argument("--apply", action="store_true", help="actually write staged files (only new files; never edits existing)")
    args = ap.parse_args()

    app_dir = os.path.abspath(args.app_dir)
    if not os.path.isdir(app_dir):
        print(f"ERROR: {app_dir} is not a directory", file=sys.stderr)
        return 2
    staging = os.path.abspath(args.staging_dir) if args.staging_dir else os.path.join(app_dir, "mitigation-staging")
    mode = "APPLY (writing staged files)" if args.apply else "DRY-RUN (nothing will be changed)"
    print(f"GORM tenant-bypass mitigation stager -- mode: {mode}")
    print(f"app dir: {app_dir}\nstaging dir: {staging}\n")

    steps = plan(app_dir, args.new_version, staging)
    for desc, lines in steps:
        print(f"- {desc}")
        if not args.apply and lines and not desc.startswith(("WARNING", "no Grails", "cannot map", "REMEMBER")):
            preview = "\n".join("    | " + l for l in lines[:15])
            print(preview)
            if len(lines) > 15:
                print(f"    | ... ({len(lines) - 15} more lines)")

    if args.apply:
        os.makedirs(staging, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        written = []
        for desc, lines in steps:
            if desc.startswith("version bump in "):
                # staged copy, never the original
                src = desc.split(" in ")[1].split(":")[0]
                dst = os.path.join(staging, os.path.basename(src) + ".proposed")
                with open(dst, "w") as fh:
                    fh.write("\n".join(lines) + "\n")
                written.append(dst)
            elif desc.startswith("write tenant hardening"):
                dst = os.path.join(staging, "FailClosedTenantResolver.groovy")
                with open(dst, "w") as fh:
                    fh.write(TENANT_HARDENING)
                written.append(dst)
            elif desc.startswith("write reverse-proxy"):
                dst = os.path.join(staging, "nginx-host-reject.conf")
                with open(dst, "w") as fh:
                    fh.write(NGINX_SNIPPET)
                written.append(dst)
        print(f"\nApplied {len(written)} staged file(s):")
        for w in written:
            print(f"  {w}")
        print("Review each file before using it. Nothing outside the staging dir was touched.")
    else:
        print("\nDry run only. Re-run with --apply to stage the files above "
              "(writes new files only, into the staging dir).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
