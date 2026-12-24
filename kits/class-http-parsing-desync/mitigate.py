#!/usr/bin/env python3
"""DRY-RUN-BY-DEFAULT mitigation for the HTTP desync class.

Prints the config changes that close the class-wide conditions
(check_exposure.py flags them). NOTHING is changed unless you pass --apply,
and even then it only writes *.new files next to the originals for you to
diff and install yourself - it never edits a live config in place.

Class mitigations it explains:
  * nginx: proxy_http_version 1.1 + keepalive 1;  with
           proxy_next_upstream off;  and cap requests per upstream connection
  * Envoy: disable non-WebSocket upgrade forwarding, or set
           max_requests_per_connection: 1 on the cluster
  * Tomcat: set the strict parsing connectors (rejectIllegalHeader, bare-LF
            rejection) available in the fixed releases
  * General: one hop should own framing - reject ambiguous TE+CL at the edge
"""
import argparse
import sys

NGINX_SNIPPET = """\
# --- desync-class hardening (nginx) ---
# Keep upstream connections short-lived so smuggled bytes cannot ride a pooled
# connection into the next user's request:
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    # cap reuse: a fresh upstream connection per request kills pool-reuse desync
    # (set max_requests_per_connection 1 on the upstream block if supported)
    proxy_next_upstream off;   # do not silently replay a request after a desync
"""

ENVOY_SNIPPET = """\
# --- desync-class hardening (Envoy cluster) ---
# CVE-2026-73548 class: do not forward non-WebSocket upgrades, and do not reuse
# upstream connections across requests:
    # per-cluster:
    #   max_requests_per_connection: 1
    # and disable the generic upgrade forwarding for non-websocket protocols.
"""

TOMCAT_SNIPPET = """\
# --- desync-class hardening (Tomcat connector) ---
# CVE-2026-136767 (bare LF) / CVE-2026-24880 (chunk extension) class:
# upgrade to the fixed releases (11.0.30 / 10.1.63 / 9.0.125 for the bare-LF
# issue) and keep strict header parsing on:
#   rejectIllegalHeader="true"
"""


def main():
    ap = argparse.ArgumentParser(description="Dry-run desync mitigation planner")
    ap.add_argument("--apply", action="store_true",
                    help="write *.new suggestion files into a temp dir (never edits live config)")
    ap.add_argument("--out", default="/tmp/desync-mitigation-suggestions",
                    help="where --apply writes suggestion files")
    args = ap.parse_args()

    print("DRY RUN - no changes made. Suggested class mitigations:\n")
    print("NGINX:\n" + NGINX_SNIPPET)
    print("ENVOY:\n" + ENVOY_SNIPPET)
    print("TOMCAT:\n" + TOMCAT_SNIPPET)
    print("EDGE POLICY (all stacks): let ONE hop own request framing. Reject any")
    print("request with both Transfer-Encoding and Content-Length, reject duplicate")
    print("or obfuscated TE, reject bare-LF head terminators, and treat HTTP/1.0")
    print("bodies as strictly length-delimited. Then the downstream parser has no")
    print("ambiguity to disagree with the upstream parser about.\n")

    if args.apply:
        import os
        os.makedirs(args.out, exist_ok=True)
        for name, body in [("nginx_desync_hardening.conf.new", NGINX_SNIPPET),
                           ("envoy_desync_hardening.yaml.new", ENVOY_SNIPPET),
                           ("tomcat_desync_hardening.txt.new", TOMCAT_SNIPPET)]:
            path = os.path.join(args.out, name)
            with open(path, "w") as fh:
                fh.write(body)
            print("wrote suggestion file:", path)
        print("These are .new files for you to review and install. Live configs untouched.")
    else:
        print("Re-run with --apply to write suggestion files under", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
