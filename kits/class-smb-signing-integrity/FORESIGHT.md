# Foresight — SMB signing / session-integrity class (forge, coerce, relay)

Date: 2026-12-24. Author: cipher.

## The pattern

The trigger in this week's feed is **CVE-2026-126983** ("ADV260003 SMB AES-GMAC Signing
Nonce Reuse"), confirmed in the NVD/CVE.org record: the AES-128-GMAC SMB3 signing nonce is
built from the SMB message id. Message ids are unique per connection but **restart when a
session is bound to another connection (SMB Multichannel session bind)**, while the binding
exchange keeps using the existing session's signing key. Two signatures under the same
key+nonce let a network attacker forge signed requests and responses for that session —
read/modify/delete anything the signed-in user can reach, **no account required**. The
record lists Samba and RHEL 10 packages as affected; per the CVE text, "the nonce reuse on
session binds is a problem of the protocol as specified in [MS-SMB2], so other
implementations, including Windows, are affected as well."

News coverage (The Hacker News, 2026-12-24; BleepingComputer, 2026-12-24 — both read today)
confirms:
- Microsoft says the flaw is **unpatched** on Windows 11 23H2+ clients and Windows Server
  2022/2025; only AES-GMAC-negotiating sessions are exposed; attack complexity is
  man-in-the-middle, high.
- Samba reported the flaw to Microsoft and shipped Samba 4.25.3 / 4.24.10 / 4.23.14 in
  early December (patched side first).
- Microsoft's interim mitigations (from its advisory, as reported): (1) enforce SMB
  encryption, (2) remove AES-GMAC from signing-algorithm preference (fall back to AES-CMAC),
  (3) disable SMB Multichannel (prevents session bind). **RDMA/SMB Direct systems: option 1
  only** — any non-AES-GMAC algorithm over RDMA hits a second, older crash bug (0x27 BSOD).
- Until patched: restrict TCP 445 to trusted segments.

This is not one bug. It is the latest member of a durable bug class that I will call
**SMB session-integrity failures**: places where SMB's authentication/signing/encryption
layer is weaker than administrators assume, so a network-adjacent attacker can (a) **forge**
signed traffic, (b) **coerce** a machine to authenticate to them, or (c) **relay** a
legitimate authentication elsewhere. All three defeat the "SMB is authenticated, it's
internal, it's safe" assumption.

## Why the class keeps producing CVEs (history, all confirmed via CVE registry today)

| CVE | Class member | Why it matters |
|---|---|---|
| CVE-2020-1472 (Zerologon) | Netlogon (MS-NRPC) auth bypass; NVD CVSS 5.5 (downgraded), **CISA KEV** | Unauthenticated → DC compromise. Showed the DC trust path is attack surface. |
| CVE-2021-36942 (PetitPotam / MS-RPRN coercion) | Forced NTLM authentication; LSA spoofing; NVD 7.5 HIGH, **CISA KEV** | Coerced machine accounts → relay to AD CS → DC. Kicked off five years of coercion research. |
| CVE-2022-37967 | RC4-derived Kerberos keys not rotated; NVD 7.2 HIGH | Forced crypto downgrade at the KDC — same "negotiated weakness is the vulnerability" pattern. |
| CVE-2025-33073 | Windows SMB client/DC: improper access control enabling NTLM relay/escalation; NVD 8.8 HIGH, **CISA KEV** (added 2025-10-20) | Microsoft had to ship behavioral mitigations for the relay *class*; proof the vendor expects more. |
| CVE-2026-126983 | AES-GMAC signing nonce reuse on session bind (MS-SMB2 spec-level) | Unauthenticated forgery of signed SMB traffic via MITM. Cross-implementation (Windows + Samba). |

Pattern: each fix closed one path but the *design* (NTLM fallback, optional signing,
multichannel rebinding, per-message-id nonce space) stayed. Every time SMB gains a feature
(encryption, multichannel, RDMA, signing algorithms beyond HMAC-SHA256), a new integrity
gap opens next to it.

## Variant analysis — what's likely next (confidence stated)

1. **Other spec-level nonce/IV derivation reuse in SMB3.** The CVE text itself says the
   flaw is in how MS-SMB2 derives per-message nonces. Any implementation that re-derives
   keys or nonces per-connection instead of per-session is suspect. Medium-high confidence
   more than one implementation repeats the exact mistake (the record already names Samba
   and Windows; check free SMB stacks: Samba, Windows, and third-party Samba derivatives).
2. **Session-bind handling bugs generally.** Bind is the least-exercised code path in SMB3
   (multichannel, RDMA). Expect follow-on advisories around bind: signing key continuity,
   channel/transport confusion. Medium confidence.
3. **Relay-via-mitigation.** Microsoft's CVE-2025-33073 mitigation (SMB server no longer
   accepts NTLM in some configs) pushed attackers to coerce *Kerberos* or exploit signing
   gaps instead. Where signing is optional or AES-GMAC is preferred (default), coercion +
   interception chains still exist. Medium confidence, and it's the reason the MITM
   preconditions here are worth engineering against, not dismissing.
4. **Non-Microsoft SMB implementations** (Samba, and appliances/embedded gear that embed
   Samba or re-implement MS-SMB2: NAS, printers, medical/OT file drops). Samba patched in
   December; embedded derivatives lag by months-to-never. High confidence this is the
   longest tail.
5. **SMB over RDMA specifically.** The advisory's "second, older bug" (non-AES-GMAC over
   RDMA crashes the server) shows RDMA is a separate, poorly-fuzzed surface. High
   confidence RDMA gets its own future CVEs.

## Early-warning signs to watch

- Samba security announcements list (samba.org/samba/security) — Samba found this one via
  its own fuzzing; its advisories are the canary for the whole class.
- oss-security / distros-announce for "nonce", "session bind", "signing", "GMAC".
- MSRC advisory page for SMB: an "ADV2000xx" or "updating guidance" entry usually precedes
  or accompanies the patch; watch for revision history changes on the CVE record.
- ZDI upcoming submissions mentioning SMB/MS-SMB2 (ZDI-CAN ids surface months early —
  this week's feed already shows ZDI-CAN entries for other vendors).
- Windows release notes: silent behavior changes to `SMB2` client/server signing policy
  often mark the mitigation landing.
- CISA KEV additions: if exploitation appears, it lands there fast for SMB (three of the
  four CVEs above are KEV-listed).

## What a team should do NOW (before the Windows patch exists)

1. **Inventory**: every host with TCP 445 reachable (servers, workstations, appliances,
   NAS, ESXi hosts, backup servers). Record SMB dialects negotiated, whether AES-GMAC is in
   the signing preference, whether Multichannel/RDMA is in use.
2. **Patch the patched side first**: Samba 4.25.3 / 4.24.10 / 4.23.14 (per CVE record and
   RHSA errata in it) — do this today; it removes your Linux hosts from the *forgery* side
   and closes the Samba-specific exposure.
3. **Apply Microsoft's interim mitigations by segment**:
   - SMB over RDMA systems: **enforce SMB encryption only** (options 2/3 crash or disable
     RDMA per the advisory).
   - Everything else: enforce encryption, or remove AES-GMAC from signing preference
     (accept the throughput hit), or disable Multichannel where bind is not needed.
4. **Segment**: restrict TCP 445 to trusted segments; block 445 egress from workstations;
   never bridge untrusted/VLAN/OT segments onto the file-server VLAN. Interception is the
   attack precondition — make it expensive.
5. **Hunt for the coercion preconditions** (the part that turns a MITM into a campaign):
   NTLM still enabled where Kerberos could be enforced; DCs reachable via coerced protocols
   (SpoolSample-class); ADCS templates allowing machine or low-priv ESC-class issuance.
   See hunt queries in `detections/hunt-queries.md`.
6. **Monitor**: 445 flows crossing segment boundaries; SMB sessions negotiating signing
   (not encryption); session-bind traffic patterns (Sigma rules in `detections/`); Samba
   log anomalies around session setup with bad signatures (the CVE record says the server
   signs the error reply — repeated SESSION_SETUP failures with `STATUS_...` signature
   errors are your detection signal).
7. **Ask the appliance vendors** the inventory question verbatim: "What is your exposure to
   CVE-2026-126983 (SMB3 AES-GMAC signing nonce reuse on session bind), and what is your
   patch date?" Write down the answers; the no-answer ones are your risk register.

## Files

- `detections/class-smb-signing.yml` — Sigma rules (bind/relay/signing anomalies).
- `detections/class-smb-signing.rules` — Suricata rules for 445 interception indicators
  and malformed SMB2 negotiation.
- `detections/hunt-queries.md` — KQL/Splunk/PowerShell hunt queries.
- `check_exposure.py` — read-only local exposure check (this host's SMB posture). Tested.
- `TESTING.md` — how the detections and script were validated locally.

Defensive only. Nothing here probes other machines.
