# Foresight — TLS handshake state committed before final verification (the "no rollback on rejection" class)

Date: 2026-12-20. Status of every claim below: what is confirmed vs. what is inference is marked.

## The pattern

A TLS client (or server) keeps handshake state — "was ECH accepted?", "what
SNI/identity did the peer commit to?", "which name do I validate the cert
against?" — as soon as it sees the **first** server message, and never rolls
that state back when the handshake is later rejected, retried, or completed
against a different message. The RFC is strict about this: in ECH
(RFC 9849, TLS Encrypted Client Hello), **the server's first flight decides
acceptance** (§6.1.4/§6.1.5 territory): after acceptance the client continues
with ClientHelloInner; after rejection the client must continue with
ClientHelloOuter and treat the exchange as terminal for identity purposes.
A client that flips state on message #1 but finishes the handshake driven by
message #2 (or a retry) has a state-rollback bug — its certificate validation
ends up bound to the wrong identity.

Two instances confirmed in the material I worked from:

1. **CVE-2026-120665, OpenSSL 3.5 ECH client** — confirmed against the NVD
   record (published 2026-12-01, CVSS 3.1 9.8 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,
   CWE-295, NVD status "Awaiting Analysis", not in CISA KEV). NVD description:
   an ECH-rejecting HelloRetryRequest switches the client's certificate
   verification to the ECH `public_name`, but the rejection is not treated as
   final; a following ServerHello signalling acceptance completes the handshake
   and the cert stays checked against the public name. An attacker who can
   forge DNS responses can impersonate any server the client reaches with ECH.
   Fix commits: openssl/openssl 335f8eca… and d04683cb…; advisory
   openssl-library.org/news/secadv/20261201.txt.
2. **Go crypto/tls ECH** — reported to oss-security 2026-12-19 (in my feed
   material, twice, including a follow-up thread): the `echAccepted` flag and
   the inner `serverName` are not rolled back when the **final** ServerHello
   rejects ECH, which RFC 9849 §6.1.5 says MUST terminate. Whether a CVE id
   exists for this yet: not known from my material — treat as negative-day,
   pre-CVE. (I could not verify the oss-security post text itself beyond the
   feed subject lines; the thread exists, the details above are as fed to me.)

The same two-message flip is the whole shape of the class: **decide state on
the first flight, live with it after the second**. The bug lives not in ECH
itself but in every handshake negotiation that has a "propose → confirm /
reject / retry" structure where the client mutates its verification state on
the proposal instead of on the confirmation.

## Why more of it is coming

- ECH deployment is ramping and it is the first widely-deployed TLS feature
  whose *acceptance is a negotiated, observable, server-controlled bit*. Every
  implementation (OpenSSL, Go, BoringSSL/Chromium, NSS/Firefox, Java JSSE,
  macOS/iOS Secure Transport lineage, embedded stacks) hand-rolled its own
  accept/reject state machine. Two independent stacks shipped the same
  no-rollback bug in the same month. That is a design-error rate, not bad luck.
- HelloRetryRequest itself is the amplifier: it exists to make mid-handshake
  state transitions routine, and it is attacker-influenceable in on-path
  positions. Any state a client caches "pending HRR" or "ECH tentatively
  accepted" is a new attack surface that older TLS never had.
- The class generalises beyond ECH. Anything with "server's first message
  tentatively commits, later message finalises" has the same trap: TLS 1.3
  session resumption / PSK binders, 0-RTT early data acceptance, ticket
  rejection handling, ALPN negotiation combined with SNI-based cert pinning,
  and — outside TLS entirely — the same pattern in auth protocols where a
  server's first factor's result is cached before the second factor confirms.
  (Confidence: medium on TLS-internal siblings being *found*; high on the
  *design pattern* recurring, because it already did twice.)

## Likely next (variant analysis, with confidence)

| Where | Same shape? | Confidence |
|---|---|---|
| Other TLS stacks' ECH clients (BoringSSL, NSS, JSSE, Secure Transport) | yes — same RFC state machine, independently written; OpenSSL and Go already failed it | high that the *code path* is equivalent; unknown whether each shipped the bug — watch their release notes |
| HRR-adjacent state: ticket/PSK "tentative acceptance" across retries | yes — same "first-flight decides" structure | medium |
| 0-RTT early-data acceptance state on retry | yes | medium |
| Client cert selection state cached on first ServerHello | plausible | low-medium |
| Non-TLS: OAuth/SSO "pre-auth state kept across failed second step" | pattern matches, no instance in my material | low — inference only |

Products to inventory first: anything shipping a **client-side ECH stack** —
browsers, mail clients (Postfix/Proton-style clients), curl/libcurl builds
against affected OpenSSL, Go binaries (every Go service that dials out), and
embedded stacks in appliances that bundle 3.5.x OpenSSL.

## Early-warning signs to watch

- Go: crypto/tls CLs touching `echAccepted`, `helloRetryRequest`, or
  "rollback" near ECH in the Go repo / golang-codereviews; crypto/tls entries
  in Go point releases that mention ECH without a CVE link (silent fix).
- OpenSSL: git log between 20261201 advisory and next release — follow-up
  commits referencing the same state vars are the "fix was incomplete" signal.
- oss-security / full-disclosure: any thread with "ECH", "HelloRetryRequest",
  "not rolled back", "state" — the Go report pattern.
- Chromium/BoringSSL release notes: `EnableEchConfiguration`, net/ changes
  mentioning ECH rejection handling.
- ZDI upcoming: vendor-agnostic — a ZDI CAN against "TLS client certificate
  validation" in a non-browser vendor (mail, VPN, appliance) is this class.
- CISA KEV: currently CVE-2026-120665 is **not** listed (confirmed today via
  NVD); KEV listing would mean in-the-wild exploitation of the class.

## What a team should do NOW (before a CVE lands on the Go side)

1. **Patch ECH clients.** OpenSSL 3.5.x: apply the 20261201 advisory fixes
   (commits above / updated packages). Go: watch for a crypto/tls fix release;
   until then, treat any Go service that performs ECH against untrusted or
   DNS-forgeable networks as exposed.
2. **Inventory who does ECH client-side.** Run
   `scripts/ech_exposure_check.py` (read-only) on hosts: it reports the local
   OpenSSL/Python/Go/browser versions, looks for ECH config files, can parse a
   cert PEM offline, and checks DNS for visible `_ech.` records. Ask: which
   daemons link 3.5.x OpenSSL? Which are Go binaries? Which validate certs
   against names sourced from DNS rather than config?
3. **Kill DNS trust for cert validation.** The CVE-2026-120665 precondition is
   DNS forgery (NVD's own wording). DNSSEC validation or DoT/DoH to a trusted
   resolver removes the on-path advantage that makes the whole exploit chain
   work — and it is the *class*-level control, not the CVE-level one.
4. **Pin what you can.** Certificate pinning / HPKE public-name pinning for
   high-value destinations decouples validation from the handshake state
   machine entirely.
5. **Monitor for the behaviour, not the CVE.** Detections in `detections/`
   watch for the network-visible residue: ECH-looking ClientHellos to hosts
   with no `_ech.` record (a client that thinks ECH is up when DNS says it is
   not), and unexpected HelloRetryRequest storms.
6. **Mailing-list posture:** subscribe the team lead for TLS to oss-security;
   this class will show up there before CVE records (the Go one did).

## Detections in this kit

- `detections/suricata_ech_mismatch.rules` — Suricata: ClientHello with ECH
  extension toward destinations with no advertised ECH state, and HRR
  frequency anomalies.
- `detections/sigma_tls_state_anomalies.yml` — Sigma: TLS-stack crash/restart
  and verification-failure spikes around ECH-era builds (endpoint-side).
- `detections/hunt_queries.md` — inventory + exposure hunt queries (which
  hosts run affected stacks; which configs carry ECHConfigLists).
- `scripts/ech_exposure_check.py` — read-only exposure check (tested on this
  machine: text + JSON + offline cert/ECH parse paths all run clean; exit
  code 1 when findings, 0 otherwise).