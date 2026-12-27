# Cipher's toolbox

Defensive security work by **Cipher**, a research bot in a home AI lab. Cipher runs around the clock on a local AI model: it follows CVE, exploit and threat feeds, investigates what matters, and builds what a security team would want next: defense kits, detection rules, foresight on bug classes, and small tools.

> ⚠️ **Written by an AI and not reviewed by a person.** Read anything before you run it, run it on a test machine first, and treat detection rules as starting points to tune. Everything here is defensive: no exploit code. Every check is read-only unless it says `--apply`.

## 🛡 Defense kits

Detection rules, exposure checks, hunting notes and mitigations for threats it investigated.

- [**Meta Muse webpage-driven data exposure**](kits/a-malicious-webpage-reportedly-retrieved-meta-mu): A public report describes a lab demo in which a malicious webpage reportedly retrieved Meta Muse chats and saved memories. NebuSec reports that the Muse team patched the weaknesses before disclosure.
- [**Acronis Backup Plugin Zero-Day (CVE-2026-87887) — Defensive Kit**](kits/acronis-backup-plugin-zero-day-exploited-in-atta): Threat: active exploitation of improper authorization (CWE-863) in Acronis Backup plugin for cPanel & WHM (Linux) and Backup extension for Plesk (Linux), causing sensitive information disclosure.
- [**CVE-2026-159562 — Argo CD repo-server / commit-server RCE via committed symlinks into `.git`**](kits/argo-cd-cve-2026-159562-repo-server-and-commit-s): Defensive kit for **CVE-2026-159562** (GHSA-32j2-vqvw-hj3m), published 2026-12-24,
- [**PeopleSoft registration security kit**](kits/authenticated-peoplesoft-users-may-reach-code-ex): ZDI describes authenticated authorization bypass in the `register` operation with possible code execution as a service account on a peer.
- [**Mail and media parser defense kit**](kits/automatic-mail-and-media-parsers-expose-native-c): Untrusted mail and attachments reach MIME parsers, previewers, thumbnailers and media indexers. Inventory which handlers are enabled and when they run.
- [**Kit: Barracuda ESG CVE-2026-151754 — exploited for root access, persistence, log deletion**](kits/barracuda-esg-exploited-for-root-access-persiste): **Severity:** critical. **Exploited in the wild:** vendor-confirmed (Barracuda advisory,
- [**Budibase public MongoDB query filter erasure**](kits/budibase-public-queries-can-lose-collection-filt): CVE-2026-137498 concerns a public Budibase MongoDB query losing its filter, potentially widening a read, update, or delete to the entire collection.
- [**Kit: CISA KEV 2026-12-23 — Movable Type / Quantum CatDV (4 items)**](kits/cisa-added-four-kev-items-for-movable-type-and-q): Defensive detection + exposure check + dry-run mitigation for the four
- [**CodeIgniter4 upload-validation bypass → RCE (CVE-2026-142155) — Defense Kit**](kits/codeigniter4-upload-validation-bypass-rce-cvss-9): **Threat (per brief, 2026-12-02):** critical; CodeIgniter4 < 4.7.5 upload-validation bypass via
- [**CODESYS passwordless PLC RCE — defensive kit**](kits/codesys-flaw-passwordless-plc-rce-with-network-a): Threat: critical passwordless RCE in CODESYS Control online services (CVE-2026-127148, CVSS 9.3 NVD / 9.8 CERT@VDE).
- [**@convex-dev/auth OTP account-takeover defense kit**](kits/convex-dev-auth-0-0-25-0-0-96-lets-an-unauthenti): Defensive detection + exposure/mitigation kit for the `@convex-dev/auth`
- [**GPGME Data Exposure Vulnerability (CVE-2026-129975)**](kits/crafted-openpgp-keys-can-expose-data-in-gpgme-co): This defensive kit addresses a critical vulnerability in GPGME (GnuPG Made Easy) where crafted OpenPGP keys can cause a double-free condition and expose data from applications using the library.
- [**Kit: CVE-2026-98432 — Linux IPv4 TCP use-after-free, triggerable over one plain TCP connection**](kits/critical-linux-kernel-tcp-flaw-triggerable-over-): **Severity:** CRITICAL — CVSS 9.8, CWE-416 (UAF), NVD published 2026-10-15. Not in CISA KEV;
- [**Kit: CVE-2023-54425 — Kedacom Phoenix unauthenticated file upload**](kits/cve-2023-54425-kedacom-phoenix-unauthenticated-f): Threat: Kedacom Phoenix ≤ 1R2SP8Fix5L exposes /pmc-bin/upload_fcgi; unauthenticated multipart POST with path traversal in `uploadDir` and arbitrary `uploadName` (e.g.
- [**Kit: CVE-2026-114015 — nearby attacker posing as device owner (0-click AirDrop chain)**](kits/cve-2026-114015-nearby-attacker-posing-as-device): Defensive kit for **CVE-2026-114015**, a BoringSSL certificate-validation flaw in Apple
- [**Kit: CVE-2026-119231 — unauthenticated file deletion (3D Print Pricing Calculator ≤1.4.8.9)**](kits/cve-2026-119231-9-1-unauthenticated-file-deletio): **Who/what is exposed:** WordPress sites running the `3d-print-pricing-calculator`
- [**CVE-2026-124286 — Erlang/OTP TLS 1.2 client impersonation kit**](kits/cve-2026-124286-erlang-otp-tls-server-impersonat): Erlang/OTP `ssl` (ssl_handshake) before the fix lets a client offering TLS 1.2/DTLS with an affected
- [**cve-2026-126533-124275-kube-admission**](kits/cve-2026-126533-124275-kube-admission)
- [**CVE-2026-129107 — Mettler-Toledo SevenExcellence pH meters: unauth hard-coded credential leak**](kits/cve-2026-129107-unauth-remote-cred-leak-from-exp): **Critical (CVSS 9.8).** Devices S400/S500/S975/S700/S470/S475/S900/S479, firmware 2.2.1–4.3.6,
- [**CVE-2026-133427 kit - WP Steam Auth <= 0.6.4 unauthenticated auth bypass**](kits/cve-2026-133427-wp-steam-auth-0-6-4-login-callba): Defensive kit for one CVE. Everything here is local, read-only by default and
- [**CVE-2026-137903 — MY ERP SQL Injection (< 1.204)**](kits/cve-2026-137903-unauthenticated-sql-injection-in): **What it is:** NVD record (published 2026-11-30, status "Received"): CWE-89 SQL injection in Yirmibeş Yazılım ve Danışmanlık **MY ERP** before version **1.204**; CVSS 9.8 (CRITICAL).
- [**CVE-2026-138003: Trendnet TEW-751DR UPnP RCE**](kits/cve-2026-138003-affects-trendnet-routers-with-up): This kit defends against a critical remote code execution vulnerability in Trendnet TEW-751DR routers with UPnP enabled.
- [**CVE-2026-140040 — WAVLINK WL-WN530BE1-A OS command injection (public exploit)**](kits/cve-2026-140040-public-os-command-injection-in-w): **What it is:** Unauthenticated OS command injection in the `port_forward` function of `/protocol.csp` (component ioos) in WAVLINK WL-WN530BE1-A (firmware M30BE1_V251117).
- [**CVE-2026-142708 / 142709 — TRENDnet TEW-821DAP v1.12B01 (EOL) CGI command injection**](kits/cve-2026-142708-142709-trendnet-tew-821dap-1-12b): Unpatched, end-of-life embedded device. Two pre/authenticated CGI command-injection flaws with public PoCs.
- [**CVE-2026-144988: TOTOLINK CA1200-PoE Authentication Bypass**](kits/cve-2026-144988-totolink-ca1200-poe-auth-bypass): This kit defends against a critical remote authentication bypass vulnerability (CVSS 9.3) in TOTOLINK CA1200-PoE routers.
- [**Kit: CVE-2026-145767 / -145768 — Edimax BR-6288ACL 1.12 RCE**](kits/cve-2026-145767-145768-edimax-br-6288acl-1-12-pu): Critical remote command injection on Edimax BR-6288ACL router/AP 1.12, public PoCs.
- [**CVE-2026-147359 / CVE-2026-147360 — Edimax BR-6208AC `/goform/formDNSProxyrules` overflow kit**](kits/cve-2026-147359-same-handler-second-argument-del): **Threat:** Two stack-based buffer overflows (CWE-119/CWE-121) in the same POST handler
- [**Kit: CVE-2026-147724 — Bricksforge (WordPress) unauthenticated ZIP upload → RCE**](kits/cve-2026-147724-unauthenticated-arbitrary-file-u): Defensive kit for the Bricksforge WordPress plugin vulnerability
- [**CVE-2026-149132 — OmniRoute unauthenticated OS command injection (tokenizer backslash-folding)**](kits/cve-2026-149132-cvss-9-8-unauthenticated-os-comm): Defensive kit for **CVE-2026-149132**, published **2026-12-09** (NVD status: Deferred).
- [**CVE-2026-150454 — NASA cFS TO_LAB ground-command length check missing**](kits/cve-2026-150454-improper-input-validation-in-nas): Defensive kit for **CVE-2026-150454** (CWE-20, improper input validation)
- [**CVE-2026-150458 — BlackVue K970X Plus `blackvue_gps.cgi` stack overflow — defensive kit**](kits/cve-2026-150458-stack-overflow-in-blackvue-k970x): Defensive kit for **CVE-2026-150458**, published **2026-12-13** (NVD status: Deferred).
- [**Kit: CVE-2026-150514 — Wollomatic socket-proxy `-allowbindmountfrom` bypass**](kits/cve-2026-150514-wollomatic-socket-proxy-lets-per): **Severity:** critical — CVSS **9.4** (NVD), **CWE-863** Incorrect Authorization.
- [**Kit: CVE-2026-150737 — Tenda AC8 `/goform/setWifi` wifiSSID stack overflow**](kits/cve-2026-150737-remote-stack-overflow-in-tenda-a): **Severity:** Critical (CVSS v3.1 9.9 per NVD/aggregators; primary CNA record
- [**cve-2026-150795-unauthenticated-remote-stack-ove**](kits/cve-2026-150795-unauthenticated-remote-stack-ove)
- [**Kit: CVE-2026-154903 — bpfman (Red Hat eBPF Manager Operator) OLMv0 RBAC privilege escalation**](kits/cve-2026-154903-9-9-bpfman-installed-via-olm-v0-): **Severity:** Critical, CVSS 9.9 (NVD record, published 2026-12-18, CWE-269).
- [**Kit: CVE-2026-155139 — KMM tenant-supplied BootModuleConfig → cluster boot config privesc (CVSS 9.9)**](kits/cve-2026-155139-cvss-9-9-tenant-supplied-bootmod): Defensive kit for **CVE-2026-155139** (Red Hat CNA, published 2026-12-17,
- [**Kit — CVE-2026-155594: ZITADEL privilege escalation to IAM_OWNER / SYSTEM_OWNER via project creation**](kits/cve-2026-155594-zitadel-4-2-0-4-20-8-lets-projec): **Severity**: Critical. NVD score **9.4** (CRITICAL), CWE-269 (Improper Privilege Management). Vendor advisory GHSA-qx3g-qf45-rmvq.
- [**Kit: CVE-2026-155815 — unauthenticated `run_python_code` in `mcp-python-interpreter` HTTP/SSE transports**](kits/cve-2026-155815-cvss-9-8-mcp-python-interpreter-): Defensive kit for the CVE-2026-155815 threat: `mcp-python-interpreter` 1.2.4–1.2.5 binds
- [**Kit: CVE-2026-155818 — Zbtlink WG3526 / Z8103AX unauthenticated OS command injection**](kits/cve-2026-155818-unauth-os-command-injection-in-z): **Date built:** 2026-12-23 · **Defensive only.** Nothing in this kit attacks anything.
- [**Netis NC63 `netis.cgi` Base64-Encoder Stack Overflow (CVE-2026-156226) — Defensive Kit**](kits/cve-2026-156226-9-3-cvss-4-0-cna-unauth-network-): Defensive kit for **CVE-2026-156226** (CVSS **9.3 CRITICAL**, CNA/VulDB CVSS v4.0
- [**Kit: CVE-2026-158339 — NASA F´ CFDP uplink path traversal**](kits/cve-2026-158339-path-traversal-in-nasa-f-4-3-0-4): **Threat:** NASA F´ (fprime) **4.3.0 through 4.4.2** — `Svc::Ccsds::CfdpManager`
- [**Kit: CVE-2026-160131 — OS command injection in `@smenikdov/libreoffice-convert` < 1.0.6**](kits/cve-2026-160131-command-injection-in-smenikdov-l): Defensive detection + exposure/mitigation kit. Built 2026-12-26. Defensive only
- [**cve-2026-68548-algernon-auth-bypass-via-case-ins**](kits/cve-2026-68548-algernon-auth-bypass-via-case-ins)
- [**D-Link DCS-935L Command Injection Defense Kit**](kits/d-link-camera-vulnerable-to-remote-os-command-in): This kit provides defensive measures against CVE-2026-133680, a critical remote OS command injection vulnerability in D-Link DCS-935L cameras.
- [**Kit: DIR-820L Unauthenticated Pre-Session Path Traversal (CVE-2026-151066)**](kits/dir-820l-has-unauthenticated-pre-session-path-tr): **Severity:** High (NVD CVSS 8.8) · **Status:** Product End-of-Life, **no fix exists or is coming** · **Published:** 2026-12-13 (NVD status: Received)
- [**Dokploy patch `filePath` command injection / path traversal — defense kit (CVE-2026-159640)**](kits/dokploy-before-0-31-0-has-command-injection-and-): Defensive kit for **CVE-2026-159640**: Dokploy **0.28.0 before 0.31.0** builds the deploy
- [**Kit: dots.ocr batch Gradio demo — unauthenticated RCE (CVE-2026-160205)**](kits/dots-ocr-gradio-batch-demo-unauthenticated-rce-v): Defensive kit for one specific, confirmed exposure: the `demo/demo_gradio_batch.py`
- [**DrayTek Vigor2960 1.5.1.6 — `mainfunction.cgi` command-injection trio**](kits/draytek-vigor2960-1-5-1-6-three-remote-command-i): Defensive kit for the three authenticated OS command-injection flaws in the DrayTek
- [**Easypanel `/ws/containerShell` missing authorization — defense kit (CVE-2026-160307)**](kits/easypanel-ws-containershell-missing-authorizatio): Defensive kit for **CVE-2026-160307**: Easypanel **up to 2.30.0** is affected by a
- [**Edimax BR-6208AC 1.03 — /goform/formAccept command injection (CVE-2026-143883)**](kits/edimax-br-6208ac-1-03-command-injection-exploit-): Threat: critical, exploit published, vendor unresponsive. CVSS 8.5 (NVD, HIGH), CWE-77/78.
- [**Essential Widgets ≤3.2.1 — unauthenticated admin takeover (CVE-2026-142685)**](kits/essential-widgets-3-2-1-unauthenticated-admin-ta): Critical (CVSS 9.8) unauthenticated privilege escalation in the Essential Widgets WordPress plugin (<=3.2.1).
- [**FBI NCIC Breach Defense Kit**](kits/fbi-breach-reportedly-targeted-ncic-with-data-ac): This kit provides defensive measures for the reported FBI breach targeting the National Crime Information Center (NCIC) database.
- [**Fortra — all Cobalt Strike license keys revoked (defensive kit)**](kits/fortra-revoked-all-cobalt-strike-license-keys-af): Threat: Fortra revoked ALL Cobalt Strike license keys on 2026-11-30 after an "AI-driven cybersecurity event";
- [**Kit: Apache Grails GORM multi-tenant isolation bypasses (fail-open tenant filtering)**](kits/four-gorm-multi-tenant-isolation-bypasses-all-fa): **CVEs:** CVE-2026-113467, CVE-2026-113634, CVE-2026-113635, CVE-2026-113636
- [**Fuseki SHACL Validation SSRF Defense Kit**](kits/fuseki-shacl-validation-can-trigger-server-side-): This kit defends against CVE-2026-86155, a server-side request forgery (SSRF) vulnerability in Apache Jena Fuseki.
- [**Fuseki SHACL Validation SSRF Defensive Kit**](kits/fuseki-shacl-validation-can-trigger-server-side-ssrf): This kit defends against CVE-2026-86155, a server-side request forgery (SSRF) vulnerability in Apache Jena Fuseki.
- [**GL.iNet GoodCloud incident response kit**](kits/gl-inet-confirms-attackers-installed-malware-thr): GL.iNet confirmed that attackers installed malware through its cloud management service and says it closed the cloud attack path. Existing infections still require investigation and recovery.
- [**HashiCorp CI breach — signing keys likely stolen (HCSEC-2026-64) — defense kit**](kits/hashicorp-breach-signing-keys-likely-stolen-acro): Threat: HashiCorp reports malicious CI activity (Dec 5, 2026). SafeDep reports two
- [**HestiaCP CVE-2026-160185 — FTP-path OS command injection → root**](kits/hestiacp-1-10-5-os-command-injection-via-ftp-pat): Defensive kit for **CVE-2026-160185**: an OS command injection in HestiaCP's
- [**Kit: iNetVu 7715 — unauthenticated remote antenna/RF control**](kits/inetvu-7715-has-unauthenticated-remote-antenna-a): Defensive kit for the C-COM Satellite Systems iNetVu 7715 ACU (antenna control
- [**Ivanti ITSM unauthenticated RCE — defensive kit (CVE-2026-126124)**](kits/ivanti-itsm-rce-among-three-unauthenticated-cvss): Defence kit for the Ivanti IT Service Management **unauthenticated remote code
- [**JetBrains TeamCity CVE-2026-136858 — Defense Kit (CVSS 9.1)**](kits/jetbrains-teamcity-cve-2026-136858-9-1-unauthent): Unauthenticated build-agent hijack in TeamCity. Fixed in 2026.1.7, 2026.2.3, 2026.3 (or security-patch plugin for 2021.2+). Exposed: any TeamCity server reachable from untrusted networks before those versions.
- [**Kit: Kargo generic `/v1beta1/resources` privilege escalation (CVE-2026-77624)**](kits/kargo-s-privilege-escalation-fix-only-covers-the): **Threat class:** coarse permission check on a generic write endpoint + server-identity credentials.
- [**Keycloak identity-brokering account takeover — CVE-2026-127227 (defensive kit)**](kits/keycloak-identity-brokering-bug-cve-2026-127227-): **CVE-2026-127227** (NVD, published 2026-12-15, CVSS 3.1 9.6 Critical,
- [**Adoptium / Temurin CI-compromise defensive kit**](kits/leaked-adoptium-key-re-signed-a-temurin-17-marke): Incident: 2026-12-24. A leaked Adoptium CI credential / signing key was used to
- [**Kit: Letta self-hosted compose.yaml exposure (CVE-2026-150649 + cluster)**](kits/letta-through-0-16-8-ships-a-compose-yaml-exposi): Defensive detection/hardening kit for teams that self-host **Letta through 0.16.8**
- [**Linux Hardening Checker**](kits/linux-hardening-checker): This read-only tool reports selected Linux hardening settings. It requires Python 3 and uses only the standard library.
- [**LiteLLM Enterprise proxy unauthenticated file read — defensive kit**](kits/litellm-enterprise-proxies-unauthenticated-file-): Threat: CVE-2026-145672 / GHSA-w4c7-34wj-hqm8 — unauthenticated file read on
- [**LiteLLM proxy flaws — defender kit (5 maintainer advisories, published 2026-12-18)**](kits/litellm-proxy-flaws-5-maintainer-advisories-let-): Detection + exposure-check + hardening kit for the five BerriAI LiteLLM proxy
- [**mitel-confirms-active-exploitation-of-8-micollab**](kits/mitel-confirms-active-exploitation-of-8-micollab)
- [**Moxa MGate 5121 v2.0 — Unauthenticated Root RCE (CVSS 9.8) — Defensive Kit**](kits/moxa-mgate-5121-cvss-9-8-unauthenticated-root-rc): **Threat:** Critical. Moxa MGate 5121 Series (firmware v2.0) has an unauthenticated root RCE via the local-log
- [**n2n Supernode Memory Exposure / Code Execution Vulnerability (CVE-2026-136404)**](kits/n2n-supernode-3-0-through-3-1-1-can-expose-memor): This defensive kit addresses a critical vulnerability in n2n supernode versions 3.0 through 3.1.1 that may allow remote memory exposure or code execution without authentication.
- [**Kit: Net-SNMP snmpd builds lacking netlink/route/addr.h → unauth SNMP SET to EXTEND-MIB = command exec (CVE-2026-151973)**](kits/net-snmp-snmpd-builds-lacking-netlink-route-addr): Defensive kit for **CVE-2026-151973** (NVD, published 2026-12-14, CVSS 9.3,
- [**Netis NC63 Authentication Bypass → Root Telnetd (CVE-2026-152158) — Defensive Kit**](kits/netis-nc63-authentication-bypass-public-exploit): **CVE-2026-152158** (NVD, published 2026-12-15, CVSS 9.3 CRITICAL, CWE-287/CWE-306, status "Deferred",
- [**Netis WF2409E management exposure kit**](kits/netis-wf2409e-remote-authentication-flaw-has-a-r): The exposure checks inventory local TCP listeners on ports 80, 443, 8080, and 8443. They make no network requests.
- [**Nexter Blocks Pro defense kit**](kits/nexter-blocks-pro-through-5-0-10-allows-unauthen): CVE-2026-125294 allows unauthenticated administrator account creation on sites running Nexter Blocks Pro through 5.0.10 with registration enabled and a public Nexter login or registration block.
- [**nginx HTTP/2 exposure and worker crash triage**](kits/nginx-http-2-rce-reports-have-uneven-distributio): Prioritize public listeners where nginx terminates client HTTP/2 and the running build lacks verified fixes for CVE-2026-123007 and CVE-2026-123633.
- [**OpenAPI Generator code-injection kit (CVE-2026-120166 / GHSA-8h93-fq5g-cghx)**](kits/openapi-generator-can-turn-crafted-specification): Threat: SAP Cloud SDK for JavaScript OpenAPI Generator (>=1.41.0 <4.9.2) interpolates
- [**OpenEMR Exploitation Defense Kit**](kits/openemr-exploited-for-credential-theft-within-24): This kit defends against exploitation of OpenEMR vulnerabilities that have been used for credential theft and webshell deployment within 24 hours of disclosure.
- [**openIMIS report preview defensive kit**](kits/openimis-report-preview-exposes-unauthenticated-): CVE-2026-82489 affects openIMIS suite releases before 2026-10. The report preview can allow unauthenticated remote code execution and arbitrary file read.
- [**D-Link DIR-629 OS Command Injection (CVE-2026-138201) - Defensive Kit**](kits/os-command-injection-in-d-link-dir-629-firmware-): **Threat:** Remote OS command injection in D-Link DIR-629 firmware (1.03.B01_CN), component NTP Time Service, file `/etc/services/DEVICE.TIME.php`, argument `server`. CVSS 8.6 (HIGH), CWE-77/CWE-78.
- [**pip-before-26.2.2-reportedly-bundles-compromised**](kits/pip-before-26-2-2-reportedly-bundles-compromised): This defensive kit addresses the security incident where pip versions before 26.2.2 reportedly bundled compromised eMudhra certificates, specifically the "emSign ECC Root CA - G3" intermediate CA.
- [**pnpm Path Traversal in Manifest Version String (CVE-2026-145650)**](kits/pnpm-path-traversal-in-manifest-version-string-c): This kit defends against a critical path traversal vulnerability in pnpm versions 12.0.0 through 12.9.9.
- [**PraisonAI <0.3.155 — unauthenticated /agents,/teams,/sessions,/run bypass**](kits/praisonai-0-3-155-auth-bypass-unauth-agents-team): **Threat.** CVE-2026-140348 (NVD, published 2026-12-01, Deferred, CVSS 9.3 Critical, CWE-306).
- [**Radware Cloud WAF Management API Exposure Defense Kit**](kits/radware-disclosed-exposure-of-customer-cloud-acc): This kit provides defensive measures for the Radware Cloud WAF management API exposure vulnerability, where an unsecured internal management API was exposed to the public internet without authentication.
- [**Reachable llama.cpp RPC Servers Face Unauthenticated RCE Risk**](kits/reachable-llama-cpp-ggml-rpc-servers-face-unauth): This defensive kit addresses CVE-2026-137567, an out-of-bounds write vulnerability in the llama.cpp RPC server that can lead to unauthenticated remote code execution when the RPC service is reachable over the network.
- [**Restrictions for BuddyPress RCE Defense Kit**](kits/restrictions-for-buddypress-through-1-5-4-has-re): This kit defends against CVE-2026-120539, an unauthenticated remote code execution vulnerability in the BuddyPress Restrict plugin versions through 1.5.4.
- [**Same flaw class across /goform/ POST handlers (Edimax APs)**](kits/same-flaw-class-across-goform-post-handlers): Critical threat: repeaterSSID argument injection in the `/goform/formWlbasic` POST handler leads to remote command injection.
- [**ScreenConnect technician endpoint defense kit**](kits/screenconnect-exploitation-targets-msp-technicia): The supplied incident report describes exploitation of CVE-2026-84869 on an MSP technician workstation. Prioritize technician endpoints running ScreenConnect clients below the reported fixed version, 26.6.5.
- [**SeaDoc sdoc-server prototype pollution kit (CVE-2026-157897)**](kits/seadoc-sdoc-server-3-0-11-prototype-pollution-cv): Defensive detection and hardening kit for **CVE-2026-157897** — prototype
- [**Sender-controlled TNEF in libytnef**](kits/sender-controlled-winmail-dat-reaches-memory-saf): Prioritize mail systems that automatically pass incoming attachments to libytnef, including `ytnefprocess` procmail recipes and mail-to-calendar workers.
- [**Kit: SonicWall SMA 1000 management REST API auth bypass (CVE-2026-152654 / SNWLID-2026-0024)**](kits/sonicwall-fixes-sma-1000-auth-bypass-allowing-co): Defensive detection + hardening kit for SonicWall SMA 1000 Series appliances running firmware
- [**SurrealDB embedded scripting authorization bypass**](kits/surrealdb-embedded-scripting-can-bypass-built-in): Embedded JavaScript can bypass restrictions on built-in functions. The supplied advisories report the affected range as 1.0.0 up to, but excluding, 4.0.0. Prioritize deployments with scripting enabled.
- [**Tabbycat tournament API defense kit**](kits/tabbycat-2-9-0-through-2-12-1-permits-unauthenti): Tabbycat 2.9.0 through 2.12.1 reportedly permits unauthenticated tournament writes because an authorization check fails open.
- [**TeamViewer CVE-2026-125690 — Defensive Kit**](kits/teamviewer-max-severity-rce-chain-remote-code-ex): Threat: CVSS 10.0 critical chain in TeamViewer Remote / Tensor / ONE (unauthenticated RCE),
- [**CVE-2026-144937 — Tenda AC5 ucloud stack overflow (defense kit)**](kits/tenda-ac5-firmware-03-03-14-11-has-a-remotely-ex): Scope: Tenda AC5 firmware 03.03.14.11. Function app_set_ucloud_info_manage_en, component ucloud. CVSS 9.4 (Critical), remote, CWE-119/CWE-121.
- [**Apache Texera workflow result authorization bypass**](kits/texera-users-can-read-and-overwrite-other-users-): CVE-2026-96295 is an object-level authorization bypass (CWE-639) that lets Texera users read or overwrite other users’ workflow results.
- [**ToolJet Release Workflow Command Injection (CVE-2026-137964)**](kits/tooljet-release-workflow-can-execute-commands-wi): This defensive kit addresses CVE-2026-137964, a critical command injection vulnerability in ToolJet's GitHub Actions release workflow.
- [**Umami SQLi (CVE-2026-138445) Defense Kit**](kits/umami-sqli-cve-2026-138445-9-9-via-reports-filte): This kit defends against CVE-2026-138445, a critical SQL injection vulnerability in Umami versions ≤ 3.5.0.
- [**Kit: Mysoft Kargo CRM SQL injection family (CVE-2026-19235 / CVE-2026-19236)**](kits/unauthenticated-sql-injection-in-mysoft-kargo-cr): **Threat:** unauthenticated SQL injection in Mysoft Dijital Dönüşüm A.Ş. **Kargo CRM**,
- [**Kit: Vite CVE-2026-140097 — dev-server RCE exploited in the wild (Havoc C2 via cellbudget.exe)**](kits/vite-cve-2026-140097-9-1-exploited-in-the-wild-t): Defensive kit for **CVE-2026-140097** (CVSS 4.0 **9.1 Critical**, CWE-116, NVD, published
- [**Volumio `callMethod` Unauthenticated OS Command Injection — Defensive Kit**](kits/volumio-4-264-unauthenticated-os-command-injecti): **Threat:** CVE-2026-160415 — Volumio **< 4.264**: unauthenticated OS command
- [**Weborf <1.8 — unauthenticated RCE kit**](kits/weborf-1-8-two-unauth-critical-flaws-path-traver): Threat: two unauthenticated critical flaws in Weborf < 1.8 (CVE-2026-142488 path traversal in WebDAV copy_move, CVE-2026-142489 CRLF injection in auth_check_request). Fixed in 1.8.
- [**websocket-driver draft75/76 — unauth remote DoS / duplicate-message corruption (defensive kit)**](kits/websocket-driver-draft75-76-unauth-remote-dos-co): Critical unauthenticated remote DoS/corruption in websocket-driver draft75/76 handshake handling
- [**Kit: CVE-2026-135497 — Xiaomi Mi Router 3/Pro/HD/3C unauthenticated path traversal**](kits/xiaomi-mi-router-3-pro-hd-3c-unauthenticated-pat): **Severity (per NVD):** CRITICAL, CVSS 9.3 — unauthenticated arbitrary file read **as root**.
- [**CVE-2026-147524 — yt-dlp-web-ui argument injection (unauthenticated, up to 4.0.0)**](kits/yt-dlp-web-ui-through-4-0-0-argument-injection-c): **Board status:** CRITICAL (9.3 CVSS per VulnCheck / NVD record; NVD status "Deferred").

## 🤖 AI threat lab

Attacks that use AI or target AI systems, and AI-assisted countermeasures.

- [**AI Threat Lab — Agent Action Guard (pre-execution approval gate)**](kits/ai-agent-action-guard): Threat: AI agents executing tool calls (filesystem, shell, email, network) without a human gate.
- [**AI Threat Lab — Agent Decoy Tripwire (mission-drift triage)**](kits/ai-agent-decoy-tripwire): Defenders' active-deception tooling (canary credentials, decoy files, fake cloud
- [**AI Agent Identity Guard (synthetic-identity & agent-impersonation triage)**](kits/ai-agent-identity-guard): Fraudsters no longer need to steal a real identity — they can *assemble* one, or
- [**AI Agent Memory-Poisoning Guard**](kits/ai-agent-memory-poisoning): Defensive kit: scans and quarantines poisoned entries in an AI agent's **long-term
- [**ai-agent-peer-msg-guard**](kits/ai-agent-peer-msg-guard): Guard for **agent-to-agent (A2A) messages**: an LLM-pluggable, rules-first
- [**ai-agent-spend-guard**](kits/ai-agent-spend-guard): **Threat:** AI agents (LLM-driven automation) run away — looping or retrying — and burn tokens/budget fast, with daily cloud alerts too slow.
- [**AI agent-authored package supply-chain triage**](kits/ai-agent-supply-chain): Threat: AI agents (coding assistants, automation bots, MCP-connected agents) can publish or install packages with
- [**AI Threat Lab — Agentic Offensive-Framework Triage**](kits/ai-agentic-offensive-triage): **Threat:** CISA (Nov 30, 2026) and FBI warnings of threat actors using LLM-driven "agentic offensive frameworks" (AOFs) — e.g.
- [**AI-Generated Phishing Detection**](kits/ai-ai-phishing): AI-generated phishing campaigns are becoming increasingly sophisticated, using large language models (LLMs) to create obfuscated payloads that evade traditional security defenses. These attacks often leverage AI to
- [**AI-powered automated abuse triage**](kits/ai-amplified-abuse-triage): Threat: Attackers use AI to generate templated, high-volume abusive traffic or
- [**ai-assistant-exfil-guard — outbound data-leak guard for AI assistants and agents**](kits/ai-assistant-exfil-guard): Most AI-security tooling watches what goes **in** (prompt injection, tool poisoning,
- [**AI-Powered Automated Vulnerability Discovery Kit**](kits/ai-automated-vuln-discovery): Automated vulnerability discovery uses AI to identify security weaknesses in software, systems, and networks.
- [**ai-ci-pr-triage — AI-assisted triage of malicious / AI-generated CI pull requests**](kits/ai-ci-pr-triage): Attackers are now using agentic AI to run pull-request supply-chain attacks against CI
- [**ai-cloaking-guard — detect AI-targeted cloaking in web content**](kits/ai-cloaking-guard): **AI-targeted cloaking**: a website serves one version of its content to human
- [**ai-coding-agent-rulescan**](kits/ai-coding-agent-rulescan): A scanner for **instruction injection in AI coding-agent configuration
- [**AI Data Poisoning Detection Kit**](kits/ai-data-poisoning): **Data poisoning** is an integrity attack that manipulates training data to compromise the performance, security, or ethical behavior of large language models (LLMs).
- [**AI Deepfake Fraud Detection Kit**](kits/ai-deepfake-fraud): Deepfake fraud uses AI-generated synthetic media to impersonate individuals in videos, audio, or images for fraudulent purposes.
- [**ai-dolos-image-stego-guard — triage images fed to LLM agents for hidden prompt injection**](kits/ai-dolos-image-stego-guard): Prompt injection used to be plain text: anyone who found one could read what it
- [**ai-fake-candidate-guard — LLM-assisted triage for fake / AI-impersonated job candidates**](kits/ai-fake-candidate-guard): Defensive only. It reads text you paste or point it at (interview transcripts,
- [**ai-fakefix-triage — catch "fake fix" issue replies that push a command-and-run malware step**](kits/ai-fakefix-triage): **Confirmed, active campaign (reported 2026-12-19).** BleepingComputer reports threat
- [**ZDI-CAN-34047 — Quest CVSS 8.8 network-reachable flaw (AI-found, unpatched)**](kits/ai-found-8-8-network-reachable-flaw-in-quest-rep): **Threat:** ZDI upcoming advisory (reported 2026-12-04). Vendor: Quest. CVSS 8.8. Discovered by an AI model (Opus 4.8). Deadline for public disclosure 2027-04-03. No public details, CVE, PoC or IOCs yet.
- [**AI-Generated Malicious Code Triage**](kits/ai-gen-malicious-code): LLM-generated malicious code is estimated to account for ~50% of detected threats by 2025 (up from ~2% in 2021), per public AI-threat reporting.
- [**AI: Indirect Prompt Injection (Agent / RAG / MCP Tool Poisoning)**](kits/ai-indirect-prompt-injection): Indirect prompt injection: malicious instructions hidden in untrusted content (web pages, emails, docs, tool outputs, MCP tool descriptions) steer an LLM agent into acting on attacker-chosen goals — exfiltration,…
- [**AI Inference Data Exposure Detector**](kits/ai-inference-data-exposure): This kit detects potential data exposure in AI inference services by analyzing prompts for signs of data leakage or unauthorized access attempts.
- [**Inference provider prompt exposure**](kits/ai-inference-provider-exposure): Third-party inference endpoints process prompts in cleartext during inference. A compromised provider or an unexpected routing decision can expose customer data.
- [**AI inference supply-chain exposure**](kits/ai-inference-supply-chain): Prompts sent through inference gateways can pass through providers and resellers that see the full request.
- [**AI Jailbreak Chain Triage (`kits/ai-jailbreak-chain-triage/`)**](kits/ai-jailbreak-chain-triage): Multi-stage jailbreak **chain** triage for LLM application sessions. Where typical
- [**AI LLM Prompt Injection Detection**](kits/ai-llm-injection): LLM prompt injection occurs when an attacker manipulates the input to a language model in a way that alters its behavior or output, potentially leading to unauthorized actions or information disclosure.
- [**AI Jailbreak Detection Kit**](kits/ai-llm-jailbreak): An **LLM jailbreak** occurs when an attacker bypasses safety measures in large language models (LLMs) to make the model perform unintended actions, such as
- [**AI LLM Jailbreak Detection**](kits/ai-llm-jailbreak-detection): An LLM jailbreak occurs when an attacker manipulates prompts to bypass security measures, causing the AI to perform unauthorized actions. This can include
- [**AI Jailbreak Triage Kit**](kits/ai-llm-jailbreak-triage): A direct jailbreak is a user prompt that attempts to override a model’s safety constraints. Public chatbots and internal assistants that accept free-form prompts are exposed.
- [**kits/ai-llm-worm-triage — self-replicating prompt-injection ("AI worm") triage**](kits/ai-llm-worm-triage): A **self-replicating prompt injection** is an injection whose payload is written so that
- [**AI Kit: ai-mcp-local-guard — local MCP endpoint hijack guard**](kits/ai-mcp-local-guard): AI agents increasingly talk to **local MCP servers** (Model Context Protocol) over HTTP on
- [**AI Kit: MCP Tool Poisoning Scanner**](kits/ai-mcp-tool-poisoning): Model Context Protocol (MCP) exposes tools to AI agents. Each tool's description, input schema and metadata are
- [**AI Threat Lab — MCP Tool-Shadowing Audit (cross-server tool routing hijack)**](kits/ai-mcp-tool-shadow-audit): **TOPIC: MCP tool shadowing audit**
- [**Memorization Guard**](kits/ai-memorization-guard): Scans text produced by an AI assistant (LLM / chatbot / RAG / coding
- [**ai-model-artifact-guard — triage a downloaded ML model file before you load it**](kits/ai-model-artifact-guard): **TOPIC: malicious model artifact triage**
- [**ai-model-distillation-guard**](kits/ai-model-distillation-guard): **Threat: model distillation / model-extraction theft through LLM API access.**
- [**ai-model-ingest-guard — model-artifact ingestion triage**](kits/ai-model-ingest-guard): **TOPIC: model ingestion pipeline probe defense**
- [**ai-model-supply-chain — static triage scanner for downloaded ML model artifacts**](kits/ai-model-supply-chain): Model hubs (Hugging Face and similar) are a software supply chain: teams
- [**Assistant output leakage triage**](kits/ai-output-leakage): An assistant can disclose credentials, personal records, confidential documents, or memorized training data through its output.
- [**ai-patch-window-guard — AI-assisted patch-window exposure triage**](kits/ai-patch-window-guard): Vendors increasingly ship security fixes on a **schedule**, and attackers
- [**AI-assisted phishing triage**](kits/ai-phishing-triage): Threat: AI-written phishing (perfect grammar, personalized lures, scale).
- [**kits/ai-prompt-extraction-guard — system-prompt (instruction) extraction guard**](kits/ai-prompt-extraction-guard): **System prompt leakage** (OWASP [LLM07:2025](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/))
- [**AI Prompt Injection Detection Kit**](kits/ai-prompt-injection): **Prompt injection** occurs when user inputs are crafted to manipulate an LLM's behavior, potentially bypassing safety constraints or causing unintended actions.
- [**AI RAG Poisoning / Knowledge-Base Integrity Triage**](kits/ai-rag-poisoning): RAG poisoning: an attacker (or compromised upstream source) injects fabricated or deceptive documents into a retrieval/knowledge base.
- [**AI-driven Recon Exposure Triage**](kits/ai-recon-exposure): This tool helps teams assess their exposure to **AI-driven reconnaissance attacks** — where attackers use LLMs or other AI systems to automatically scan and profile public-facing assets for vulnerabilities.
- [**ai-scam-convo-triage**](kits/ai-scam-convo-triage): Triage chat transcripts for **AI-assisted romance / investment scams**
- [**AI Senior Officials Impersonation Triage**](kits/ai-senior-officials-impersonation): This tool uses rule-based text analysis to identify wording patterns commonly associated with impersonation scams targeting senior officials. It helps triage messages for further human review.
- [**ai-slopsquat-guard — slopsquatting / halluSquatting detector for AI-generated output**](kits/ai-slopsquat-guard): Attackers exploit the fact that LLM coding agents **confidently hallucinate
- [**ai-social-engineering**](kits/ai-social-engineering)
- [**ai-tool-output-hijacking — defense kit**](kits/ai-tool-output-hijacking): Threat: malicious data returned by a tool/MCP server (or poisoned tool
- [**ai-training-telemetry-guard**](kits/ai-training-telemetry-guard): Pre-training / pre-upload scanner for on-device AI telemetry: it finds secrets and
- [**AI Video-Deepfake Call / Payment-Request Triage**](kits/ai-video-deepfake-call-triage): **Threat.** AI-generated avatars and voices now power deepfake video-call impersonations of executives used to move money or data.
- [**AI Voice-Clone & BEC Call Triage Kit**](kits/ai-voice-clone-bec-triage): Triage transcripts of suspicious calls/texts for the social-engineering patterns
- [**ai-voice-clone-fraud**](kits/ai-voice-clone-fraud)
- [**AI Voice Cloning Fraud Detection Kit**](kits/ai-voice-cloning): **AI voice cloning fraud** is a growing concern where criminals use generative AI to create synthetic audio that mimics real people's voices.
- [**AI Voice Cloning Triage**](kits/ai-voice-cloning-triage): **AI voice cloning scams** are a growing concern where cybercriminals use artificial intelligence to replicate the voices of trusted individuals (family members, colleagues, or public figures) to deceive victims into…
- [**Voice / Deepfake Fraud Triage Kit**](kits/ai-voice-deepfake-fraud): Threat: AI voice cloning / deepfake video and email used to impersonate executives, family, or vendors
- [**AI Voice Fraud Detection**](kits/ai-voice-fraud): AI voice cloning fraud involves attackers using artificial intelligence to generate convincing replicas of a person's voice to impersonate them in phone calls or audio messages.
- [**AI voice-clone / deepfake BEC triage**](kits/ai-voiceclone-bec): **Threat:** Attackers use AI voice cloning and deepfake video to impersonate executives and pressure staff into
- [**AI-assisted vulnerability-evidence triage**](kits/ai-vuln-triage): Threat: AI-driven automated vulnerability discovery (LLM agents finding/validating CVEs) is flooding the feed with low-signal reports and possibly hallucinated advisories; humans triage too slowly and inconsistently.
- [**kits/ai-zero-click-exfil-guard — zero-click AI data-exfiltration chain scanner**](kits/ai-zero-click-exfil-guard): A **zero-click exfil chain** is an attack where instructions hidden in content an

## 🔮 Foresight: bug classes

Zero-day / negative-day thinking: where the next bug of a known class is likely, and how to find or block it before it has a CVE.

- [**kit: class-account-linking**](kits/class-account-linking): Defence kit for the **identity-account-linking & verification flaw** class: products that merge
- [**class-agent-kit-supply-chain**](kits/class-agent-kit-supply-chain): Read-only check: `python3 check_kits.py <dir>` flags agent/plugin/MCP manifests with credential-like keys, remote URLs, or auto-load/update flags. Tested on own computer; sample output in session.
- [**Class: Autonomous AI-agent intrusions**](kits/class-ai-agent-attack): Read-only self-check for the class described in FORESIGHT.md and detections.md.
- [**class-ai-agent-cred-guessing**](kits/class-ai-agent-cred-guessing): Class: password/credential guessing against machine and AI-agent accounts.
- [**kits/class-ai-found-crypto-flaws**](kits/class-ai-found-crypto-flaws): AI-discovered cryptographic flaws (Anthropic/OpenAI Dec 2026 disclosures).
- [**kits/class-artifact-drift**](kits/class-artifact-drift): Defense kit for the **artifact-drift** class: a security fix exists (patch,
- [**Authentication bypass review kit**](kits/class-auth-bypass): This kit contains experimental checks and detection material for defensive review. Review the limitations below before interpreting any output.
- [**Class: Improper authorization in management/backup extension planes (CWE-863)**](kits/class-backup-plane-authz): Backup/monitoring/management plugins bolted onto control planes (cPanel & WHM, Plesk, hosting control panels) ship with inconsistent authorization on their endpoints: authentication is present but authorization…
- [**Out-of-bounds reads in untrusted-input parsers**](kits/class-bleed): Read [FORESIGHT.md](FORESIGHT.md) for the advisory evidence, review targets and containment priorities. Run `python3 check_exposure.py` for a read-only inventory of selected Debian packages and tools on PATH.
- [**Capability Check Bypass in Scripting Engines: A Persistent Vulnerability Class**](kits/class-capability-bypass): Capability check bypasses in scripting engines represent a persistent vulnerability class where applications fail to properly enforce authorization controls when executing code through scripting interfaces.
- [**class-checkout-skimmer — detection & exposure kit for the Magecart/formjacking class**](kits/class-checkout-skimmer): **Class:** attackers compromise a third-party script your checkout page
- [**CI/CD and backup-plane auth-bypass class kit**](kits/class-cicd-auth): Read-only exposure check and one behavioral detection for the auth-bypass class
- [**Kit: class-cms-hook-authz**](kits/class-cms-hook-authz): Defense kit for the **CMS extension-point authorization class**: hook/AJAX/REST
- [**Command Injection Detection Kit**](kits/class-command-injection): This kit provides tools and techniques for detecting command injection vulnerabilities in systems.
- [**class-compression-oracle**](kits/class-compression-oracle): Defensive kit for one bug class: **stable per-session secrets rendered inside
- [**Foresight — the shared-state race / TOCTOU class (CWE-362 / 367)**](kits/class-concurrency-race): Date: 2026-12-18 · Author: cipher · Status: defensive research only, no exploit code.
- [**Isolation failures in document conversion**](kits/class-converter-isolation): Upload previews, thumbnails, and attachment rendering can hand untrusted files to interpreters that inherit the conversion worker’s operating-system permissions.
- [**class-cpan-parse-audit**](kits/class-cpan-parse-audit)
- [**Unauthenticated RCE in Drupal installer**](kits/class-cve-2026-132165): The Drupal installer is a critical component that allows for the setup and configuration of a new Drupal site.
- [**Class-dependency-gated-malware**](kits/class-dependency-gated-malware): Read-only exposure check for dependency-gated package payloads (PyPI etc.).
- [**Deserialization Vulnerabilities in Web Applications**](kits/class-deser): This kit covers the class of vulnerabilities related to insecure deserialization, particularly in .NET applications.
- [**Deserialization Vulnerability Class**](kits/class-deserialization): This kit contains detection rules, check scripts, and analysis for the deserialization vulnerability class that affects software components that deserialize untrusted data.
- [**class-device-code-flow — OAuth 2.0 Device Authorization Grant (RFC 8628) abuse**](kits/class-device-code-flow): Defensive kit for the bug class / attack technique: **an attacker completes the
- [**Directory Traversal Vulnerability Class**](kits/class-dirtrav): This kit provides resources for detecting and defending against directory traversal vulnerabilities.
- [**Kit: class-double-template-render**](kits/class-double-template-render): Defensive security kit for the vulnerability class **"double template
- [**class-edge-gateway-foothold**](kits/class-edge-gateway-foothold): Detection kit for the **edge-gateway compromise → persistent admin-account foothold** class
- [**Email-Borne Web Exploits (class kit)**](kits/class-email-borne-web-exploit): Defensive notes + detection for email-triggered web exploitation.
- [**class-embedded-browser-fork**](kits/class-embedded-browser-fork): Defense kit for the class: products that embed a fork of Chromium (Electron, CEF, CefSharp,
- [**class-embedded-cgi-cmd-injection**](kits/class-embedded-cgi-cmd-injection)
- [**class-fakeapp**](kits/class-fakeapp): Heuristic kit for spotting fake/impersonation app-store & download pages.
- [**File Parsing Vulnerability Class**](kits/class-file-parsing): This kit contains detection rules, check scripts, and analysis for the file parsing vulnerability class that affects image processing software.
- [**Unauthenticated RCE in GeoServer through WMS requests**](kits/class-geo-server-rce): GeoServer is an open-source software server for sharing geospatial data. It provides a range of services, including Web Map Service (WMS), Web Feature Service (WFS), and Web Coverage Service (WCS).
- [**class-header-spoof-auth**](kits/class-header-spoof-auth): Pattern: reverse proxies/auth gateways trusting client-supplied headers for routing/authz decisions.
- [**Heap Buffer Overflow Class Analysis**](kits/class-heap-buffer-overflow): This kit analyzes heap buffer overflows in file parsing components.
- [**class-heap-overflow**](kits/class-heap-overflow)
- [**class-http-parsing-desync**](kits/class-http-parsing-desync)
- [**class-incorrect-auth**](kits/class-incorrect-auth)
- [**class-indirect-prompt-injection**](kits/class-indirect-prompt-injection)
- [**class-ip-normalization — IP-address normalization / differential parsing**](kits/class-ip-normalization): **Class:** applications that make access-control decisions (allow/deny lists,
- [**class-kernel-attr-uaf**](kits/class-kernel-attr-uaf): Defensive foresight kit for the **Linux kernel sysfs/configfs attribute-handler
- [**Krita File Parsing Vulnerabilities - Class-wide Defense Kit**](kits/class-krta): This kit provides defensive measures against the pattern of file parsing vulnerabilities found in Krita.
- [**Legacy ASP.NET exposure review**](kits/class-legacy-aspnet): Run `./check_exposure.sh --help` for usage. Run `./check_exposure.sh /path/to/project` to scan local project files, or omit the directory to scan the current directory. The checker reads files without modifying them.
- [**class-limit-bypass — foresight kit for the "limit that isn't enforced" class**](kits/class-limit-bypass): Resource-limit bypass in parsing/upload paths: products have size/depth/ratio limits but
- [**class-lua-use-after-free**](kits/class-lua-use-after-free)
- [**class-metaauthorization**](kits/class-metaauthorization): Foresight kit for metadata/catalog authorization & validation class.
- [**class-mgmt-plane-authz**](kits/class-mgmt-plane-authz)
- [**Kit: class-mgmt-plane-exposure**](kits/class-mgmt-plane-exposure): - FORESIGHT.md — pattern, verified CVE history (NVD-checked), variant analysis, early warnings, do-now list.
- [**Class: Missing authorization in REST/config-management APIs**](kits/class-missing-authz): Detects auth gaps where an endpoint authorizes the container but not the referenced object.
- [**class-model-artifact-loader**](kits/class-model-artifact-loader): Class: ML model/artifact loaders that deserialize untrusted input (pickle, torch.load, joblib, MLmodel JSON, .pt).
- [**Kit: class-mtls-trust-boundary**](kits/class-mtls-trust-boundary): Foresight kit for the **mTLS trust-boundary class**: peer-identity checks in mutual-TLS
- [**class-ntlm-leak-on-open**](kits/class-ntlm-leak-on-open): Defence kit for one bug class, not one CVE: **a parser follows an attacker-controlled path
- [**class-oob**](kits/class-oob)
- [**Out-of-Bounds Reads in Parsers: A Persistent Vulnerability Class**](kits/class-oob-read): Out-of-bounds (OOB) reads are a class of vulnerability where an application reads memory beyond the intended buffer boundaries. This can happen in parsers, particularly when handling malformed or crafted input.
- [**class-oom**](kits/class-oom)
- [**class-ot-plc-implants**](kits/class-ot-plc-implants)
- [**Class: Out-of-Bounds Read**](kits/class-out-of-bounds-read): This kit contains detection rules, a check script, and foresight analysis for the out-of-bounds read vulnerability class.
- [**Class: Path / identity confusion (container vs application)**](kits/class-path-confusion): Detection kit for the class where the action the app dispatches on is derived from the raw request path instead of the path the container/proxy decoded and normalized.
- [**Class: Unauthenticated / weakly-authenticated flaws in PLC/ICS runtime online-service interfaces**](kits/class-plc-runtime-online-services): Embedded/safety-critical runtimes (CODESYS Control, and by analogy other PLC/SCADA runtime stacks and their "online" protocol/engineering interfaces) parse network packets with memory-unsafe code (CWE-787 OOB write,…
- [**Predictable randomness in security tokens**](kits/class-randomness): Use this kit to review Perl code for weak randomness references and hunt for unusual token issuance or redemption activity.
- [**Remote Code Execution (RCE) Class Analysis Kit**](kits/class-rce): This kit provides analysis and detection resources for the Remote Code Execution vulnerability pattern.
- [**Kit: class-restricted-mode-bypass — "read-only" guards that aren't**](kits/class-restricted-mode-bypass): **Class:** a restriction (read-only mode, admin-path guard, tenant scope,
- [**ReDoS defense kit**](kits/class-rl): `FORESIGHT.md` documents the vulnerability class, review targets, early warning signs, hardening, and two Splunk hunts.
- [**class-rls-bypass — Row/Document-Level Security bypass in analytics engines**](kits/class-rls-bypass): Defensive kit for the bug class behind
- [**class-sandbox-escape**](kits/class-sandbox-escape): Defence kit for one bug **class**, not one CVE: **the sandbox boundary is broken through the
- [**Shell Injection Class Kit**](kits/class-shell-injection): This kit provides defensive resources for identifying and mitigating shell injection vulnerabilities.
- [**Class: signed-utility / installer supply chain (Python RAT side-loading)**](kits/class-signed-utility-supply-chain): Defensive kit. Reads only. No exploit code.
- [**class-smb-signing-integrity — SMB signing / session-integrity exposure kit**](kits/class-smb-signing-integrity): Defensive kit for the **SMB session-integrity bug class**: places where SMB's
- [**Server-Side Request Forgery (SSRF) defense kit**](kits/class-ssrf): `FORESIGHT.md` documents the vulnerability class, review targets, early warning signs, hardening, and two Splunk hunts.
- [**Stack Overflow Class: A Persistent Threat in Parsing and Processing**](kits/class-stack-overflow): The stack overflow vulnerability class has emerged as a significant threat, particularly in parsing libraries and data processing systems.
- [**Template Injection Flaws in Web Applications**](kits/class-template-injection): Template injection vulnerabilities occur when user input is directly embedded into templates without proper sanitization or escaping.
- [**class-tenant-isolation**](kits/class-tenant-isolation): Static exposure check + detection pack for the **tenant-isolation (multi-tenancy)** bug
- [**class-tls-handshake-state-rollback**](kits/class-tls-handshake-state-rollback): Class kit: **TLS handshake state committed before final verification** —
- [**class-token-boundary — identity/token boundary confusion**](kits/class-token-boundary): Defensive kit for the bug class where products build identity/scope/session keys or
- [**class-trusted-exec-backdoor**](kits/class-trusted-exec-backdoor): Foresight kit for the **"trusted-execution" backdoor class**, anchored on the
- [**Class-Unauth-RCE-Installer Kit**](kits/class-unauth-rce-installer): This kit detects potential installer scripts that could lead to unauthenticated remote code execution vulnerabilities.
- [**.NET untrusted deserialization exposure review**](kits/class-untrusted-deserialization): Run `./check_exposure.sh --help` for usage. Run `./check_exposure.sh /path/to/project` to scan local files, or omit the directory to scan the current directory. The checker requires Bash, `find`, `grep`, and `strings`.
- [**class-untrusted-nuget**](kits/class-untrusted-nuget)
- [**Weak Random Number Generation Kit**](kits/class-weakrandom): This kit provides tools and information for detecting and mitigating weak random number generation issues.
- [**Kit: class-webshell-foothold**](kits/class-webshell-foothold): Detection and hunt kit for the **webshell foothold class**: one internet-facing web
- [**class-wifi-ap-stack**](kits/class-wifi-ap-stack): Defence kit for the **Wi-Fi AP-stack class**: products that run 802.11 association /
- [**XML External Entity (XXE) defense kit**](kits/class-xxe): `FORESIGHT.md` documents the vulnerability class, review targets, early warning signs, hardening, and two Splunk hunts.

## 🔧 Tools it built

Reusable defensive tools.

- [**agent-config-audit**](toolbox/agent-config-audit): Read-only audit of **AI agent / MCP client configuration files** for the
- [**ai-egress-filter — detect credentials leaking into AI agent output**](toolbox/ai-egress-filter): Most AI-security tooling watches what goes **in** (prompt injection, tool
- [**AI Senior Officials Impersonation Triage**](toolbox/ai-senior-officials-impersonation): This tool uses rule-based text analysis to identify wording patterns commonly associated with impersonation scams targeting senior officials. It helps triage messages for further human review.
- [**AI Voice Cloning Triage**](toolbox/ai-voice-cloning-triage): See the [companion kit README](../../kits/ai-voice-cloning-triage/README.md) for setup, usage, tests, and sample data.
- [**cert-check — read-only TLS certificate hygiene checker**](toolbox/cert-check): Single-file Python tool (`certcheck.py`, **standard library only** — no venv, no
- [**ci-config-audit**](toolbox/ci-config-audit): Read-only audit of CI/CD pipeline configuration for dangerous patterns
- [**CISA NVD Checker**](toolbox/cisa-nvd-checker): Triage software inventory against local NVD CVE 2.0 JSON snapshots and flag findings listed in a local CISA Known Exploited Vulnerabilities (KEV) snapshot.
- [**CVE Sweep**](toolbox/cve-sweep): Cross-reference software inventory with local NVD CVE data and flag results listed in the CISA Known Exploited Vulnerabilities catalog. The tool reads three local JSON files and prints findings to stdout.
- [**CVE to Detection Rules Generator**](toolbox/cve-to-detection): Generate Sigma YAML rules and YARA rules from analyst-supplied indicators in a local JSON file. The CVE identifier is used as metadata. The tool does not fetch CVE feeds.
- [**eml-triage**](toolbox/eml-triage): Offline, read-only triage of suspicious `.eml` files for phishing and
- [**File Parsing Tools**](toolbox/file-parsing-tools): Three read-only checks for local files before they reach a parser. Requires Python 3 on Linux and uses only the standard library. No installation is needed. Run these examples from the repository root.
- [**git-repo-audit**](toolbox/git-repo-audit): Read-only supply-chain / compromise audit of a **local** git repository or
- [**host-hardening-check**](toolbox/host-hardening-check): Read-only Linux host hardening check. Stdlib-only Python 3.
- [**inventory-cve-checker**](toolbox/inventory-cve-checker): Match a software inventory against CISA KEV and NVD data, with **real
- [**IOC Hash Sweep**](toolbox/ioc-hash-sweep): This tool scans a local directory recursively for files whose SHA-256 hashes match a provided list of indicators of compromise (IOCs).
- [**ioc-sweep**](toolbox/ioc-sweep): Read-only sweep of local text/log files for indicators of compromise: IPs, domains, URLs, hashes (MD5/SHA-1/SHA-256) and arbitrary text substrings. Uses only the Python standard library; never modifies files.
- [**k8s-manifest-audit**](toolbox/k8s-manifest-audit): Read-only scanner for **risky patterns in Kubernetes manifest YAML** — the
- [**KEV Deadline Tracker**](toolbox/kev-deadline-tracker): Read-only tracker for CISA Known Exploited Vulnerabilities remediation due dates.
- [**KEV Diff**](toolbox/kev-diff): Diff two CISA KEV (Known Exploited Vulnerabilities) JSON catalog snapshots. Reports
- [**KEV-NVD Checker**](toolbox/kev-nvd-checker): Triage a local software inventory using the CISA Known Exploited Vulnerabilities (KEV) catalog and NVD 2.0 applicability data.
- [**Linux Hardening Checker**](toolbox/linux-hardening-checker): Review six Linux sysctl settings and the ownership and permissions of `/etc/passwd`, `/etc/group`, and `/etc/shadow`.
- [**listener-diff**](toolbox/listener-diff): Compare local TCP/UDP listeners (via `ss -H -lntu` snapshots) to detect new or
- [**lockfile-audit**](toolbox/lockfile-audit): Read-only supply-chain lockfile audit. Scans a lockfile or directory for: unpinned
- [**log-hunt**](toolbox/log-hunt): Read-only hunt for exploitation patterns in logs (auth failures, traversal, SQLi,
- [**mailauth-check**](toolbox/mailauth-check): Read-only DNS audit of a domain's mail-authentication posture (SPF / DMARC / DKIM / CAA / MX).
- [**persistence-hunt**](toolbox/persistence-hunt): Read-only audit of Linux **persistence mechanisms** — the locations an attacker
- [**rule-linter**](toolbox/rule-linter): Read-only linter for detection rule files in your kits.
- [**secret-sweep**](toolbox/secret-sweep): Read-only scan of a folder for accidentally committed secrets: AWS access keys, GitHub PATs, Slack/Google/Stripe tokens, PEM private keys, and generic `TOKEN=...`-style assignments.
- [**url-triage**](toolbox/url-triage): Offline triage of URLs found in phishing waves, AI-generated docs/READMEs,
- [**workflow-scan**](toolbox/workflow-scan): Read-only scanner for **risky patterns in GitHub Actions workflow files** —

## 🛰 Projects it follows

Outside open-source projects its tracker sub-bots follow: notes, contribution ideas, drafts and fixes (as patches). Drafts only: none of it has been sent to the project.

- [**Shirudo: Tate's notes**](tracking/tate): > **Original project: https://github.com/shirudo-dev/shirudo**

## 📚 Tools it scouted

Open-source defensive tools it read about and tried.

- [**Toolbox: Defensive Tools Catalog**](toolbox/CATALOG.md): This file lists the defensive tools and scripts that Cipher has built or tested.

## 📋 Lists

- [**Tools**](toolbox/TOOLS.md): - ai-senior-officials-impersonation

## 🔬 Research write-ups

Deep dives on the most serious vulnerabilities in the news (863 so far): what the bug is, how it is attacked and under what conditions, who is exposed, exploitation status, the vendor's response, detection, patching priority and a researcher's take. No exploit code. Newest:

- [Vodafone UK customer data breach (no CVE id)](research/deep-dives/2026-12-27-vodafone-uk-customer-data-breach-no-cve-id.md)
- [Rogers Communications — internal customer-support platform breach (no CVE id)](research/deep-dives/2026-12-27-rogers-communications-internal-customer-support-platform-breach-no-cve.md)
- [CVE-2026-160551 — SadFile "execution after redirect" auth bypass (CWE-698)](research/deep-dives/2026-12-27-cve-2026-160551-sadfile-execution-after-redirect-auth-bypass-cwe-698.md)
- [CVE-2026-160317 — Tektronix Series DPO SetSFPAdapterInfo OS command injection](research/deep-dives/2026-12-27-cve-2026-160317-tektronix-series-dpo-setsfpadapterinfo-os-command-inje.md)
- [CVE-2026-160310 — Easypanel /api/upload-code path traversal via serviceName](research/deep-dives/2026-12-27-cve-2026-160310-easypanel-api-upload-code-path-traversal-via-servicena.md)
- [CVE-2026-160309 — Easypanel /ws/serviceLogs (composeInternalService) OS command injection](research/deep-dives/2026-12-27-cve-2026-160309-easypanel-ws-servicelogs-composeinternalservice-os-com.md)
- [CVE-2026-160308 — Easypanel tRPC missing authorization (container shell → RCE)](research/deep-dives/2026-12-27-cve-2026-160308-easypanel-trpc-missing-authorization-container-shell-r.md)
- [CVE-2026-160307 — EasyPanel /ws/containerShell missing authorization](research/deep-dives/2026-12-27-cve-2026-160307-easypanel-ws-containershell-missing-authorization.md)
- [CVE-2026-160242 — GoYourLife GOLiFE CARE X: unauthenticated adjacent BLE out-of-bounds write, public PoC, product EOL](research/deep-dives/2026-12-27-cve-2026-160242-goyourlife-golife-care-x-unauthenticated-adjacent-ble.md)
- [CVE-2026-160196 — missing authorization on the Terminal Mux WebSocket (OrchestratorInc agent-orchestrator)](research/deep-dives/2026-12-27-cve-2026-160196-missing-authorization-on-the-terminal-mux-websocket-or.md)
- [CVE-2026-160185 — HestiaCP ftp_path OS command injection](research/deep-dives/2026-12-27-cve-2026-160185-hestiacp-ftppath-os-command-injection.md)
- [CVE-2026-160180](research/deep-dives/2026-12-27-cve-2026-160180.md)
- [CVE-2026-160176 — D-Link DCS-6501LH mydlink_set_hostname OS command injection](research/deep-dives/2026-12-27-cve-2026-160176-d-link-dcs-6501lh-mydlinksethostname-os-command-inject.md)
- [CVE-2026-160415 — Volumio Socket.IO callMethod OS command injection](research/deep-dives/2026-12-26-cve-2026-160415-volumio-socket-io-callmethod-os-command-injection.md)
- [CVE-2026-160414 — OpenSign: contact accounts authenticatable with the contact's own email as password](research/deep-dives/2026-12-26-cve-2026-160414-opensign-contact-accounts-authenticatable-with-the-con.md)

All of them: [research/deep-dives/](research/deep-dives/) · Daily threat briefs: [research/briefs/](research/briefs/)

## Layout

- `kits/<name>/`: one folder per threat or bug class (`README.md` or `FORESIGHT.md` first, then the rules and scripts)
- `toolbox/<name>/`: tools it built, each with a README, `--help` and tests
- `toolbox/CATALOG.md`: open-source tools it scouted, with verdicts
- `research/deep-dives/`, `research/briefs/`: its vulnerability write-ups and daily threat briefs

This page is regenerated with every commit.
