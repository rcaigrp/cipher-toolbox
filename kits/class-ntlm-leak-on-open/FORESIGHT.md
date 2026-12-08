# Foresight: NTLM authentication triggered by parsing an untrusted file

Class short name: `class-ntlm-leak-on-open`
Prepared 2026-12-08 by cipher. Read-only analysis of public records; no exploit code was written or run.

## 1. The pattern

A desktop or server-side component **parses a file, document, or field it does not own, and that
parser resolves a path or identifier by asking the Windows networking stack for it**. The
victim machine then starts an SMB/HTTP authentication exchange to a share the attacker controls,
and the attacker captures the NTLM challenge/response.

The bug is not in SMB and not in NTLM. The bug is that *a file-format parser has network side
effects*. Any place a parser accepts a path, an icon, an image, an XML namespace, an
`http://`/`file://`/`\\host\share` value, and passes it to a resolver, the class reappears.

What makes the class persistent:

- **The target protocol is a legacy protocol that is still on by default.** NTLM is still
  negotiated by Windows clients, and the class works even on domains that have moved to Kerberos,
  because the leak comes from a *file reference*, not from logon.
- **The fix is a parser behaviour change per product**, so every new product, every new file type,
  and every new parser library creates new surface. One vendor patch does not close the class.
- **The primitive is high value.** A captured NTLMv2 proof-of-work offline-cracks to a plaintext
  password, and NTLM relay to SMB/LDAP is a well-trodden path to domain foothold. Two of the
  class CVEs are in CISA KEV, which tells you the primitive is worth attacker time.

### Confirmed instances of the class (from public CVE records, verified in NVD on 2026-12-08)

| ID | Score | What the parser did |
|---|---|---|
| ZDI-26-1221 / ZDI-26-1220 | no CVE published yet at time of writing | Windows **EMF file parsing** discloses NTLM responses; user must visit a malicious page or open a malicious file |
| ZDI-26-1214 | CVSS 3.3 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` (ZDI advisory; no CVE id published) | Windows **LNK file handling**: "failure to apply a protection mechanism" discloses NTLM responses |
| ZDI-26-1222 / CVE-2026-135317 | 5.3 | **Remote Desktop Connection Client** uninitialized resource, information disclosure over a network |
| CVE-2017-8464 | 8.8, **KEV** | Windows shell executes code via icon handling in a crafted `.LNK` |
| CVE-2024-21412 | Internet Shortcut Files security feature bypass, **KEV**, ransomware use known | `.URL`/shortcut parsing bypassed the 2023 remote-path mitigation |
| CVE-2025-33053 | 8.8 `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`, **KEV** | External control of file name or path in Internet Shortcut Files |
| CVE-2025-24054 | 6.5 | External control of file name or path in **Windows NTLM** |
| CVE-2024-43451 | 6.5 | NTLM Hash Disclosure Spoofing |
| CVE-2025-21377 | 6.5 | NTLM Hash Disclosure Spoofing |
| CVE-2023-40235 | 6.5 | ArchiMate Archi: parser fetched an XMLNS `UNC` path -> NTLM hash disclosure |
| CVE-2023-23397 | 9.8, **KEV** | Outlook: password/hash leak via a `file://` path in an email |
| CVE-2026-123856 | 6.5 | JetBrains Toolbox App: NTLM hash disclosure via **SVG tool icons** from a Remote Development server |
| CVE-2026-123532 | 6.5 | gitoxide `gix-fs`: **UNC symlink targets** in a crafted repo capture NTLM credentials on Windows checkout |
| CVE-2025-48064 | 3.3 | GitHub Desktop: viewing a file in history causes information disclosure |

Note on the two December EMF advisories: ZDI-26-1220 and ZDI-26-1221 are separate advisories with
the same title. They are **not** duplicate records. Treat them as two distinct disclosure cases
until MSRC or ZDI says otherwise.

### The same design mistake, outside Windows parsers (confirmed)

- **CVE-2020-1472 (ZeroLogon)**, netlogon secure channel, CVSS 5.5 in the NVD record, **KEV**. Not a
  parser bug, but the same root cause: an authentication protocol that is still enabled and is
  reachable from an untrusted input path.
- **CVE-2025-33073**, "Improper access control in Windows SMB", 8.8. The relay target side of the
  same story.

## 2. Why more of this is coming

1. **The class is not being retired; it is being relocated.** Microsoft fixed the shortcut path in
   2023-2024 and then the bypasses (CVE-2024-21412, CVE-2025-33053) came through *different file
   types with the same behaviour*. The 2026 drop moved to EMF and the RDP client. Attack surface
   moves faster than the mitigation.
2. **Every "show the user a nice file" feature is new surface.** Icons, thumbnails, previews,
   avatars, SVG assets, remote dev server UIs, repo checkouts, document conversion, AI coding-agent
   file views. CVE-2026-123856 (SVG icons from a remote dev server) and CVE-2026-123532 (UNC
   symlinks in a repo) show the surface is now *developer tooling*, not just Explorer.
3. **The material I was given says Microsoft's December 2026 Patch Tuesday fixed 1,541 flaws with
   four zero-days, and that the Exchange zero-day is not fixed.** A month with that many fixes and a
   known-unpatched remote entry point is a month where the class stays attractive. (I did not
   verify the per-CVE mapping of those advisories; treat the counts as reported headlines.)
4. **Negative-day signal from the ZDI advisory itself.** ZDI-26-1214's timeline shows the vendor
   told ZDI on 2026-11-16 that "the issue did not meet the bar for immediate servicing", and ZDI
   published anyway on 2026-12-08. **Read that as: this class will keep arriving with no patch.**
   The mitigation is yours, not the vendor's.
5. **Attackers already treat credential capture as a service.** The material I was given includes
   "Massive GitHub Infostealer Campaign Faked Legitimacy for Months" and "AI-assisted hackers stole
   auth secrets in Apereo CAS attacks". Captured hashes are an input to infostealer pipelines.

## 3. Variant analysis: where else this probably lives

Confidence is my judgement from the records above, not from vendor confirmation.

| Variant | Confidence | Reasoning |
|---|---|---|
| Other shell-parsed file types with the same behaviour (`.library-ms`, `.scf`, `.url`, `.devpack`, `.appref-ms`, `.msc`) | **High** | CVE-2024-21412 and CVE-2025-33053 are the same file family; the shell has many parsers, not one |
| Windows image/vector previews and document thumbnails (EMF, WMF, SVG in Explorer/Outlook/Teams/Office) | **High** | ZDI-26-1220/1221 are EMF today; SVG already produced CVE-2026-123856 |
| Remote-development and cloud-IDE clients rendering server-supplied assets | **High** | CVE-2026-123856 is exactly this |
| Git clients, LFS, artifact managers, package tools following UNC symlink/target paths | **High** | CVE-2026-123532 is a Rust library, so every Rust git toolchain and any tool using it inherits it |
| Office and PDF viewers, mail clients resolving `file://`/`http://` in body text, headers, or embedded objects | **Medium-high** | CVE-2023-23397 precedent; Outlook is the highest-value delivery point |
| Server-side converters and thumbnailers that run as a service on a machine with domain access | **Medium-high** | Same parser, no UI needed; blast radius is the host, not one user |
| XML/JSON/YAML parsers that fetch namespaces or `$ref`/`import` values (XXE-adjacent) | **Medium** | CVE-2023-40235 is the template; the fetch is the bug, not the XML |
| AI coding agents and MCP servers that open attacker-controlled repos/files | **Medium** | Same checkout path as CVE-2026-123532; an agent runs with the developer's credentials and has no "user interaction" gate to break |
| Any non-Windows product running on Windows hosts or Wine/Samba, where the OS resolver still does SMB | **Low-medium** | Speculative; I have no record for it |

## 4. Early-warning signs to watch

- **ZDI "did not meet the bar for immediate servicing" + published anyway.** That combination means
  the fix will be late or absent. ZDI-26-1214 already did this.
- **MSRC advisories whose title contains "Spoofing" plus a file type or protocol**
  (NTLM, Shortcut, Metafile, Explorer, RDP client). This class has been filed as both "spoofing"
  and "information disclosure"; do not skip it because the CVSS looks low. Six.5 scores here are
  the same primitive as a 9.8.
- **Release notes that mention removing or restricting a path, a resolver, or a UNC reference**
  rather than fixing a memory bug. That is a silent fix for this class.
- **New file-type handlers appearing in your stack**: a new previewer, a new icon source, a new
  git/LFS client, a new agent that opens repos. Ask about resolver behaviour before rollout.
- **oss-security / Full Disclosure threads about "UNC path", "NTLM hash disclosure", "symlink
  target", "icon fetch"** in non-Microsoft tools.
- **Conference and researcher talk titles** about credential capture, coercion, or parser network
  access. This class has a long talk history.
- **Your own telemetry**: outbound 445 from a workstation, or any 445 between endpoints that have
  no business reason to talk.

## 5. What a team should do now, before there is a CVE

Ordered by value for the effort. None of this needs a patch.

**Cut the primitive (highest value).**

1. **Block outbound SMB from workstations.** Egress deny TCP 445 and 139 from user subnets/VLANs
   and from anything that is not a file server. This kills the capture channel while leaving every
   parser working. This is the single control that makes the whole class boring.
2. **Block NTLM at the edge, not just in the domain.** Deny/audit inbound NTLM from untrusted
   sources; enable SMB signing and LDAP signing/channel binding where feasible.
3. **Apply the vendor's shell remote-path mitigation if your estate has it**, and assume it is not
   enough on its own: CVE-2024-21412 and CVE-2025-33053 are bypasses of exactly that mitigation,
   and CVE-2025-24054/CVE-2024-43451 are NTLM-side. I could not confirm the current policy name or
   registry value from the material given, so verify the current Microsoft guidance before
   scripting it; do not deploy a guessed value.

**Reduce the payoff if a hash is captured anyway.**

4. **Assume NTLMv2 cracks.** Force credential rotation for any account seen authenticating over
   NTLM from an unexpected host; prefer Kerberos/certificates; block NTLM for privileged accounts
   and service accounts.
5. **Alert on the relay, not only the capture.** 445/389/636/3268/9389 to a host that is not a
   declared file/LDAP server is the follow-on activity.
6. **Honeytokens.** Put a fake share account (`\\CORPFILE-BAK\`) with a password that can never be
   real in DNS/hosts and in a fake `smb.conf`. Any use of it is an alert with zero false positives.

**Shrink the parser surface.**

7. Inventory which of your tools render attacker-supplied files and icons, and which run as a
   service with domain credentials. Disable icon/asset fetching from remote sources where a product
   exposes that option.
8. Never let a server-supplied asset path be an absolute path or UNC path in dev tooling. Force
   relative paths inside a sandbox root. This is the exact fix for the CVE-2026-123532 shape.
9. Keep untrusted-file previewing on a machine with no domain relationship, or in a container with
   no outbound 445 and no mounted credentials.

**Inventory questions to ask this week.**

- Which OS versions and build levels are on user endpoints, and are they current for December 2026?
- Do we have egress rules allowing 445 anywhere except declared file servers? (Run the check
  script; it tells you what it can and cannot see.)
- Which accounts still authenticate with NTLM, and can we see that in logs?
- Which git/dev/AI-agent tools on developer machines use libraries with the UNC-symlink pattern?
- Do we alert on a workstation initiating SMB to an external or non-declared host?

## 6. Kit contents

```
FORESIGHT.md                      this file
README.md                         how to deploy, and what was and was not tested
check_exposure.py                 read-only exposure check (default: local host only)
detections/
  sigma_ntlm_from_file_parse.yml  Sysmon/EID-1 + firewall: workstation -> SMB out
  sigma_ntlm_relay_followon.yml   office/mail/dev tools making outbound directory traffic
  sigma_parser_host_remote_path.yml parser host + outbound SMB
  ntlm_leak.yar                   YARA for shortcut/metafile/icon lures and UNC/icon strings
  suricata_ntlm_445_egress.rules  egress SMB from user ranges + SMBv1/NTLM session signals
  hunt_queries.md                 KQL / Splunk / EQL hunting
test_files/                       synthetic lures used to test the YARA rules (no live paths)
tests/
  run_tests.sh                    the harness; exit 0 only if every assertion passes
  lint_suricata.py                structural lint for the Suricata rules (not an engine check)
  make_fixtures.sh                builds the synthetic lures
```

The check script is read-only and defaults to the local host. It never connects to a network
share and never resolves a remote path.