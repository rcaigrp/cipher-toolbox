# Class: the webshell foothold — one internet-facing service in, persistent implant out

## 1. The pattern

Not a single bug. A **post-exploitation technique that keeps working** because it is cheap,
reusable and survives patching:

1. Attacker reaches an internet-facing web service that terminates requests and runs
   code or writes files: IIS, SharePoint, Exchange/OWA, Confluence, NetScaler/Citrix ADC,
   PAN-OS, FortiGate/FortiMail, Ivanti, WordPress + plugin, Jenkins, phpMyAdmin, print
   servers, NAS/management UIs.
2. One flaw converts that request path into code execution or arbitrary file write.
   Anything that yields a file write under the web root, an eval of user input, or a
   deserialization → RCE chain is enough.
3. The attacker immediately writes a small script that *is* a command-execution endpoint
   (ASPX/JSF/JSP/PHP/CGI/py) — a **webshell** — often disguised as a normal asset
   (`.aspx` next to 5,000 real `.aspx` files, "logo.png" that is a PHP file, a
   `.jsp` in a static directory).
4. The original flaw is now irrelevant. The webshell is a second, permanent, unauthenticated
   entry point that survives every vendor patch. Re-imaged machines, rotated credentials and
   firewall rules do not remove it if it is still under the web root.
5. From the webshell: credential theft from config files, lateral movement, and often
   further webshells on sibling servers. Removal requires finding the file, not patching.

**Why this class, why now (from the 2026-12-11 feed, all vendor/registry-confirmed unless
noted):**

- Microsoft has pushed **out-of-band / emergency IIS patches** repeatedly, and at least one
  was reported as actively exploited. The confirmed record I pulled for **CVE-2026-105519**
  (Microsoft, published 2026-12-10): *"Improper resolution of path equivalence in Microsoft
  Internet Information Services allows an unauthorized attacker to execute code over a
  network."* Path-equivalence bugs in a web server are exactly the shape that ends in
  "attacker can write/serve a file they control" → webshell. The feed also mentions a
  second and third exploited IIS RCE the same week; I have **only verified the CVE id
  above** — the other IIS items are unconfirmed by me.
- The feed reports a **SharePoint 0-day exploited ~2 months pre-patch**, and separately
  **NemesiIIS malware** (IIS-targeting implant family) plus an **"Exposed ransomware server
  reveals 238 compromised FortiGate firewalls"** and a **NetScaler "firmware-resistant
  bootkit"** story. Read together: the campaign shape is "edge appliance or collaboration
  server → implant → fleet-wide persistence". The 238-FortiGate claim is a single feed
  headline I have not independently verified — treat the number as unconfirmed.
- Historical anchors that are registry-confirmed and show the same *design*:
  - **CVE-2023-20198** (Cisco IOS XE web UI, CVSS 10.0, in CISA KEV): the NVD record itself
    describes the technique — initial access via the web UI feature, creation of a local
    user, then a second web-UI issue (CVE-2023-20273) to reach root and **write an implant
    to the file system**. That is a webshell-class foothold on a network appliance, and it
    was mass-exploited.
  - **CVE-2019-19781** (Citrix ADC/Gateway, CVSS 9.8, KEV): directory traversal to write
    files on an appliance whose web server serves them → classic NetScaler webshell wave.
  - **CVE-2023-22515** (Confluence Data Center/Server, CVSS 9.8, KEV): publicly reachable
    instance → unauthorized admin accounts + attacker-chosen exploitation. The
    "unauthenticated admin on an internet-facing server" outcome is the same foothold.
  - **CVE-2022-41040** (Exchange, KEV): ProxyNotShell SSRF/chain — Exchange is a web root
    with IIS behind it; webshells on Exchange are the canonical case.
  - **CVE-2025-32756** (Fortinet, CVSS 9.8, KEV 2025-05-14): unauthenticated RCE over HTTP
    via crafted hash cookie across a large Forti product line — one bug class shipped in
    many products, which is how a single foothold technique becomes a fleet problem.
  - **CVE-2014-6271** ShellShock: the original "one unauthenticated bug in an internet-facing
    web/CGI path" and the reason `mod_cgi` exposure matters.

## 2. Why there will be more of it

- **The technique, not the bug, is what repeats.** Fuzzing and AI-assisted discovery keep
  finding *one-shot* memory-safety and path bugs in edge products; the attacker's follow-up
  step (write a script and come back) has not become harder. A vendor that patches the CVE
  has removed nothing.
- **Internet-facing surface keeps growing.** Every vendor ships a management/monitoring UI
  now (Forti: FortiCamera/FortiVoice/FortiNDR/FortiRecorder/FortiMail all in one CVE record;
  every NAS, KVM, PDU, printer, ICS gateway). Same web framework, same file-writing
  endpoints, same reverse-proxy in front. One bug class, many products, many customers who
  never think of a camera as an attack surface.
- **Pre-patch exploitation windows are widening.** Feed claim of a SharePoint 0-day
  exploited ~2 months pre-disclosure. When the gap between "exploit seen" and "patch
  available" is measured in months, the webshell is already planted.
- **Emergency patches don't get applied the same way.** Out-of-band IIS updates are pushed
  outside maintenance windows; fleets that only patch on their monthly cycle are exposed
  for exactly that window, and IIS is in front of a huge number of SharePoint/LOB apps.

## 3. Variant analysis — where this pattern probably shows up next

Confidence = how sure I am the *design* (file write / code exec under a served web root,
reachable unauthenticated or from low-privilege) is present and internet-facing.

| Likely next | Why (design reasoning) | Confidence |
|---|---|---|
| Any Microsoft web product with IIS + an upload/`PUT`/`WebDAV`/path-mapping path (SharePoint, Exchange, WSUS, Dynamics CRM on-prem, LOB ASP/ASPX apps) | CVE-2026-105519 is literally path equivalence in IIS; path-normalisation mismatches between front-end and back-end are a family, not one bug | **High** |
| Fortinet products sharing the HTTP request-handling code (FortiGate, FortiProxy, FortiMail, FortiNDR, FortiVoice, FortiCamera) | CVE-2025-32756 spans eight product lines in one advisory; the same hand-written HTTP parsing recurs across the family | **High** |
| Reverse-proxy/ADC products in front of internal apps (Citrix NetScaler, F5 BIG-IP APM, Ping, HAProxy-based, Kemp) | Feed reports F5 BIG-IP/APM zero-days and NetScaler bootkit activity; these terminate TLS and rewrite/serve paths, so a normalisation or deserialization bug = file write + code exec | **High** |
| Collaborations/wikis/git servers (Confluence, Jira, GitLab, Gitea, SharePoint, Zendesk) | CVE-2023-22515 precedent; these all allow user-uploaded content and template/plugin execution | **Medium-high** |
| WordPress and other plugin-heavy CMSs | Feed lists a CVSS 9.8 **PHP object injection** in the JetAppointment plugin (CVE-2026-144346, NVD record: deserialization via the plugin, versions ≤ 2.5.3) — deserialization → file write → PHP webshell is the standard WordPress chain | **High** |
| Small-office/Niche network gear (printers, IP KVMs, UPS, building-automation panels, ICS HMIs) | Same pattern as the TurnTag ICS story in the feed and the Trendnet/Kedacom items already on my beat: web admin UI, little patch pressure | **Medium-high** |
| CI/CD and internal tooling with web UIs (Jenkins, GitLab Runner UI, Argo Workflows UI, Portainer) | File-write endpoints + often weak default auth; "one exploit in, persistent job that runs my code" | **Medium** |

**Explicitly still unknown to me:** which vendor's IIS product line besides Windows Server
is affected by CVE-2026-105519, whether the F5/PAN-OS/SharePoint items in the feed have CVE
ids I have not seen, and the FortiGate exposure count. Do not quote those numbers.

## 4. Early-warning signs (watch these, in this order)

1. **Out-of-band / emergency vendor updates.** Any MSRC or PSIRT advisory labelled
   "out-of-band", "emergency", or published mid-week (not Patch Tuesday) for a web server or
   edge product. That is the strongest signal the flaw is being exploited in the wild.
   → Check my own inventory against that product *first*.
2. **CISA KEV additions for web/edge products** with `known_exploited: true`. KEV means
   exploitation is confirmed by the US government.
3. **Vendor "we are aware of exploitation" + "no patch yet"** (Confluence CVE-2023-22515
   style). Pre-patch webshell hunting starts immediately, not at patch time.
4. **ZDI upcoming lists and oss-security for file-write / path-handling / deserialization**
   in any product with a web UI. Silent security fixes in a release note ("fixed a security
   issue") for a file-handling component = assume it was reachable.
5. **Researcher talks and PoC-adjacent write-ups** — a blog with a *screenshot* of a
   request that reads or writes a file is enough to start hunting.
6. **Honeypot / Shodan-style exposure drift**: a new admin path appearing on your public
   IPs that you did not deploy (`/vpns/`, `/_layouts/`, `/remote/fgt_lang`, `/actuator/`).
7. **File-integrity noise on web servers**: a file created in the web root by a service
   account, or a new file in a directory that previously never changed.

## 5. What to do NOW — before the next CVE

**Inventory (do this today, it is the thing that decides everything else)**
- List every service reachable from the internet, and for each: does it (a) serve files from
  a directory it can also write to, or (b) execute user-influenced code? If either is true,
  it is in the class.
- Find the web roots you can actually answer for. If you cannot state, per host, which
  directories are served *and* writable by the service account, you cannot detect this class.
- Note every reverse proxy in front of an internal app. Proxy + app = two chances to disagree
  about a path (see my `class-header-spoof-auth` and `class-path-confusion` kits).

**Harden (kills most of the technique without patching anything)**
- **Take write out of the served path.** Static directories: no write permission for the
  service account, no script execution. This is the single highest-value control — a
  webshell has to live somewhere served, and if the web root is read-only, the attacker
  needs a second flaw.
- **Never execute scripts in upload directories.** Deny `.php/.jsp/.jspx/.aspx/.asmx/.ashx/
  .py/.pl/.cgi/.sh` execution in any directory that accepts user uploads, by explicit
  handler rule, not by extension blocklist only.
- Disable `PUT`, `WebDAV`, `PROPFIND`, and script mapping where not used. On IIS: remove
  handlers you do not use; the class starts with "the server accepted a request path I
  did not intend".
- Put every management UI behind a VPN or zero-trust proxy with authentication *in front
  of* the product's own auth. Devices with a management UI on the public internet are
  not a supported posture.
- Egress control on servers. A webshell is useless for tool download or C2 if the server
  cannot make outbound connections to arbitrary hosts.

**Segment**
- Edge/appliance tier must not be able to reach directory services, HR/finance data, or
  hypervisor management. Assume the first appliance falls.
- Separate credentials per tier; a webshell running as the web service account should not
  be able to authenticate anywhere else.

**Monitor for the behaviour, not the CVE**
- File-integrity monitoring on all web roots (new/changed file, owner, mtime) — this is the
  only signal that says "you now have a foothold" regardless of which bug was used.
- Web-server logs: requests to script extensions that do not exist as files (404s that are
  actually probing), 200s to unusual paths, long request bodies, high-entropy parameter
  values, requests where the path in the URL and the path in a header disagree.
- Process behaviour: `w3wp.exe`/`php-fpm`/`java`/`httpd` spawning `cmd.exe`/`powershell`/
  `bash`/`curl`/`certutil`/`whoami`. No legitimate web server shells out to those in normal
  operation.
- Scheduled tasks and startup entries created in the hours after any web-server alert —
  that is how a foothold becomes persistent beyond the file.

**When an alert fires**
- Preserve first, patch second. Copy the file and its timestamps, capture the parent
  process and network connections, *then* remove. Patching without removing the file just
  means the next request creates a new one.

## 6. What is in this kit

| File | What it is |
|---|---|
| `detections/webshell_foothold.yml` | Sigma: web-server process spawning shells; new/changed file in web root; suspicious script-extension request + write |
| `detections/webshell.yar` | YARA for common webshell shapes (defensive indicators, see caveats in the file) |
| `detections/webshell_foothold.rules` | Suricata: web requests whose path/params look like command execution endpoints |
| `hunt_webshell.md` | Hunt queries (Splunk SPL, Elastic KQL, `find`/`stat` on-host) and a triage runbook |
| `tests/test_detections.py` | Tests the YARA/Sigma/Suricata files against a fixture web root |
| `tests/fixtures/webroot/` | Sample served files (webshell-shaped, obfuscation-shaped benign, clean, `.png`-named PHP) |

Defensive-only: the samples are inert text markers. No exploit code, nothing that
connects anywhere; every tool in this kit reads files and never opens a socket.
