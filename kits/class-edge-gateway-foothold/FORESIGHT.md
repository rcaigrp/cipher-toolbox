# Class: edge-gateway gateway compromise → persistent admin-account foothold

## 1. The pattern

Not one CVE. A repeating **attack lifecycle against internet-facing edge gateways** — VPN
concentrators, firewalls, WAFs, secure web gateways, reverse proxies — that works even when
every individual bug gets patched:

1. **Reach**: a flaw in the component that *terminates untrusted traffic for other systems*:
   the appliance's own embedded web server, management GUI, or VPN handshake. Often
   unauthenticated: `PR:N`, remote, network-reachable (the "edge" is by definition on the
   internet).
2. **Convert**: RCE as the appliance's privileged user, or an auth bypass that executes
   requests "as an administrator".
3. **Persist in the control plane, not the payload**: create or modify **administrator
   accounts, admin certificates, SAML/OAuth trust settings, config/backup files, or export
   the config**. No webshell needed on appliances with immutable OS images — the appliance's
   *own database* is the persistence layer.
4. **Survive patching**: because persistence is data (admin accounts, certs, trust
   relationships), updating the firmware does **not** remove it. Feeds in this material:
   FortiWeb attackers "create rogue admin accounts ... to maintain access"; "plant admin
   backdoors that survive patching". Re-patching without rebuilding + re-seeding identity
   leaves the door open.
5. **Pivot**: the gateway authenticates to, and trusts, the internal network. Compromised
   gateways are used to reach internal apps ("gain access to internal applications").

Why it keeps working: the class has huge reward (one box = the front door + trust anchor to
the LAN), small target set (a few vendors, few versions, many unpatched), and the persistence
step is bug-independent. Patch the auth-bypass CVE and the rogue admin from last month is
still there.

## 2. Evidence (this feed + verified records, 2026-12-17)

Confirmed in this material:

- **Fortinet FortiWeb** — CVE-2026-142383, CVSS 9.8, CWE-22 path traversal in the management
  GUI: "remote unauthenticated attacker can bypass authentication and execute any requests
  as an administrator" (NVD record checked 2026-12-17; **in CISA KEV, added 2026-12-16**).
  Affected: 8.0.2–8.0.5, 7.6.5–7.6.9, 7.4.10–7.4.13, 7.2.12. Discovered internally by
  Fortinet PSIRT using an AI model (per BleepingComputer); patched Dec 9; exploited within a
  week. Attackers create rogue admin accounts, steal device configurations, reach internal
  apps (bleepingcomputer.com, Dec 16 2026).
- **Cisco Secure Firewall ASA / FTD** — CVE-2026-131524, CVSS 10.0, RCE as root via the VPN
  web server (crafted HTTP requests). NVD: "Received" status as of 2026-12-17. Cisco learned
  of exploitation in November; **the fix shipped Sep 16 inside a scheduled hardening release
  that grouped bug fixes under shared CVEs**; the individual CVE + public advisory came
  Dec 15 (thehackernews.com, Dec 16). Four further VPN flaws were disclosed alongside; the
  September hardening releases do **not** cover them (details unconfirmed).
- **Ivanti Connect Secure** — CVE-2026-104935 (CVSS 8.6, auth bypass → arbitrary code exec),
  exploited since at least Oct 1 as a zero-day, KEV-added Oct 30 together with
  CVE-2026-111357 and CVE-2026-118527; Ivanti's advisory says exploitation occurs when the
  three are **chained** (hub.ivanti.com advisory text via search, Dec 2026).
- **F5 BIG-IP APM** — CVE-2026-145717, RCE when APM is provisioned with a VDI profile
  (my.f5.com K000163963, found via search; exploit status not confirmed in what I read).
- Feed headlines, not independently verified here: "CVE-2026-154139 CVSS 9.6 AV:A" and
  "CVE-2026-154160 CVSS 10.0 AV:N/PR:N/S:C" (no vendor/name given in the material —
  could not attribute them); "US Justice Department confirms cyberattack amid AI hacking
  wave" / "Hackers Breach U.S. Justice Department Emergency Alert System Using AI-Assisted
  Attack Tools" (target/product unknown from the material); RandReaper UEFI wiper.
- Background: this class produced the 2023–2024 ASA/FTD, Fortinet, Ivanti and Citrix ADC
  exploitation waves; the feed also carries "Security advisories aren't always the starting
  gun for exploitation" and "CVEs have doubled this year, but the Vulnpocalypse hasn't
  arrived" — i.e. disclosure volume is rising while the exploitation pattern above repeats.

## 3. Variant analysis — where else this exact design lives

Confidence: **high** that the pattern recurs in 2027 Q1 (it recurs annually); **medium** on
specific next products (depends on which bug is found, not on design).

| Product family | Same design property | Confidence |
|---|---|---|
| Other Fortinet products with embedded GUI auth (FortiProxy, FortiPAM, FortiSRA — the 2023–25 FortiGate/FortiWeb auth-bypass and CVE-group history is the base rate) | management GUI + auth layer in front of admin request handlers | high that variants get found; medium this specific quarter |
| Palo Alto PAN-OS (global-protect portal, management web server) | single internet-facing daemon with admin + auth + web UI | high |
| Ivanti Policy Secure / EPMM / Neurons | same product line already exploited this year | high |
| F5 BIG-IP APM / Access, NGINX Controller | VPN + VDI profile + embedded server | medium |
| SonicWall SonicOS, Sophos XG/SG, WatchGuard, Check Point, Juniper (NS/VPN) | remote-access VPN endpoint, admin plane on same box | medium |
| Open-source gateways/bastions (HAProxy, small-panel products, Proxmox-style mgmt UIs on edge VPS) | same auth-bypass shape, slower patches, less telemetry | medium |
| The "hardening release" pattern itself (Cisco Sep 16 → Dec 15 disclosure) | any vendor shipping bundled security fixes in scheduled maintenance with grouped CVEs | **high** — this is a *process* variant: the code was patched months before anyone outside the vendor knew; teams cannot patch what they cannot map to a CVE |

The strongest negative-day signal in this material is not any CVE — it is the Cisco
disclosure-lag story: fix shipped Sep 16, advisory Dec 15, exploitation confirmed Nov. Teams
that wait for per-CVE advisories are blind for ~3 months.

## 4. Early-warning signs to watch

1. **Scheduled/maintenance releases without named CVEs** from ASA/FTD, FortiOS/FortiWeb,
   PAN-OS, ICS/PS: read release notes for "security" bullets; diff binaries/fingerprints if
   you can; treat them as silent patches (and therefore silent zero-days).
2. **KEV drops with no advisory context** (FortiWeb was KEV-listed the day the "rogue admin
   accounts" coverage ran): KEV-add dates are a harder signal than vendor blog dates.
3. **oss-security / Full Disclosure**: any new "path traversal in management interface" or
   "authentication bypass" entry for a gateway vendor = variant signal for the whole family.
4. **ZDI upcoming lists**: 4 BlueZ entries in this feed show ZDI pipeline is active; a
   gateway vendor CAN ID appearing months early is a negative-day buy.
5. **Vendor threat-activity notices** (FortiGuard threat intel, Ivanti "limited number of
   customers", Cisco PSIRT open VIs): often precede public CVE mapping.
6. **Telemetry signals of step 3 (persistence)**: new admin account / admin role assignment /
   admin cert enrollment / config export or config-download from a gateway with no change
   ticket. These fire even when the entry CVE is unknown to you.
7. **Talks/research**: BlackHat/BSides previews on edge-device post-exploitation and
   "persistence survives patching" are usually 3–6 months ahead of exploitation.

## 5. What a team should do NOW (before the next CVE)

Inventory questions:

- Which internet-reachable appliances exist (VPN, firewall, WAF, proxy, bastion, MDM), what
  exact versions, and which had their management GUI / VPN web server exposed to 0.0.0.0/0?
- When was each last **rebuilt** (not upgraded)? A box upgraded after a suspected compromise
  may still carry rogue admins.
- Who/what can create admin accounts on each gateway, and can that be done from the GUI at
  all, or only via IdP-synced SCIM/LDAP?
- Do we monitor the gateway's own logs, or only the perimeter it protects?

Hardening:

- Management GUI/VPN web server behind an allow-list source or zero-trust access proxy; never
  directly on the internet. Disable unused modules (e.g. F5 APM VDI profiles when unused,
  ASA webvpn if unused).
- Enforce MFA on every gateway admin account; move admin creation to IdP/SCIM so rogue local
  accounts are visible deltas.
- Signed/verified config backups; re-seed admin identity from IdP after any suspected
  compromise; treat "patch without rebuild" as insufficient after an intrusion.
- Ship gateway logs (auth events, admin-account CRUD, config export, cert enrollment) to the
  SIEM; they are immutable-ish appliance DB writes — exactly what step 3 leaves behind.

## 6. Class-wide detections in this kit

Behaviour, not CVE signatures:

- `detection/edge_gateway_admin_persistence.yml` — Sigma rules for gateway log sources:
  admin account creation/role change outside change windows, config export, admin cert
  enrollment, auth-bypass-shaped bursts (401/404 then immediate 200 on admin paths,
  encoded-traversal fragments in URIs), management-plane access from non-allow-listed IPs.
- `detection/suricata-edge-gateway.rules` — Suricata rules: traversal/encoding fragments in
  requests to gateway web roots and admin paths; VPN-web-server crash-trigger shapes;
  gateway config-export endpoints hit without a matching admin session pattern.
- `detection/hunt_queries.md` — Splunk/KQL/EQL hunt queries for the same behaviours.
- `check_exposure.py` — **read-only** inventory/exposure assessment: parses a user-supplied
  asset CSV, flags gateway products/versions against a local watch list, checks listener and
  admin-account-list hygiene on *this* machine, and (opt-in `--probe <own-hosts>`) makes
  single benign unauthenticated GET requests to *your own* assets to see if admin paths are
  internet-reachable. It never brute-forces, exploits, or touches third parties.
- `tests/` — unit tests with mocked HTTP and sample gateway logs under `samples/`.

## 7. What is still unknown

- Vendor/name of the unattributed 9.6/9.8/9.9/10.0 CVEs in the feed (CVE-2026-1541xx,
  -154632, -28706): not identifiable from the material; do not assume they are gateways.
- Whether the DOJ EAS breach used an edge-gateway entry point — the material does not say.
- Exact scope of the "four more" Cisco VPN flaws and whether the Sep hardening releases fix
  them.
- Whether rogue-admin persistence in FortiWeb survives a firmware upgrade (feeds say
  backdoors survive patching generally; FortiWeb specifics unconfirmed).