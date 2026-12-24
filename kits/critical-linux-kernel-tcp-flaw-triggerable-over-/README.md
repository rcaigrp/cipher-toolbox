# Kit: CVE-2026-98432 — Linux IPv4 TCP use-after-free, triggerable over one plain TCP connection

**Severity:** CRITICAL — CVSS 9.8, CWE-416 (UAF), NVD published 2026-10-15. Not in CISA KEV;
NVD `known_exploited: false`. No public exploit claimed by the sources; no IOCs exist
(this is a kernel race, not malware).

**The bug (from the NVD record):** `tcp_v4_syn_recv_sock()` transfers ownership of
`ireq->ireq_opt` to the child socket (`newinet->inet_opt`) without copying it. A second CPU
concurrently processing a retransmitted SYN for the same request socket can send a SYNACK via
`tcp_check_req()`; `ip_build_and_send_pkt()`/`ip_options_build()` then read `opt->optlen` twice
under only `rcu_read_lock()`. TCP child sockets are not `SOCK_RCU_FREE` and
`inet_sock_destruct()` frees `inet_opt` with plain `kfree()` → use-after-free in
`ip_options_build()`. Upstream fix: *"ipv4: free inet_opt and ireq_opt after an RCU grace period."*

**Why it got worse this week:** the original report framed the trigger as MPTCP-based. Jann Horn
(Project Zero) published a test showing the same UAF fires over **one ordinary single TCP
connection** — duplicate/fragmented SYN retransmission drives two cores, KASAN (on a *modified*
test kernel with a widened race window) caught the read of freed memory. MPTCP-off is no longer a
mitigating factor. Practical exploitability is **not established** (Horn says he was not
exploring it; the PoC ran on a patched KASAN kernel, not a stock one) — but reach is now
"anyone who can complete a TCP handshake with your host", so exposure is every internet-facing
Linux host on an unpatched kernel.

## Who is exposed

- Any Linux host **accepting inbound IPv4 TCP** running a kernel **before** the first fixed
  stable releases: **5.10.272, 5.15.223, 6.1.190, 6.6.159, 6.12.113, 6.18.56, 7.2.10** (mainline 7.3).
- The NVD record notes the bug has existed since the ~4.4 era, and that **a similar issue exists
  with request socket migration** (`net.ipv4.tcp_syncookies` path) — so "we don't use MPTCP" and
  "our services are niche" are not triage answers.
- Distribution kernels per the source article (distro trackers cited there; verify on your
  vendors' own pages):
  - Ubuntu: 5.15.0-203.213 (22.04), 6.8.0-149.149 (24.04), 7.0.0-43.43 (26.04); older LTS via Ubuntu Pro.
  - Debian: 6.1.190-1 (bookworm security archive), 6.12.113-1 (trixie).
  - RHEL: via Red Hat security bulletin (specific RHSA not confirmed in the source material).
- **Patching the package is not enough: a reboot into the new kernel is required.** On Ubuntu,
  third-party kernel modules (DKMS) need rebuilding.

## Files

| File | What it does |
|---|---|
| `check_exposure.sh` | Read-only check of THIS machine: kernel version vs fixed-version table, distro package versions, sysctls, listening TCP services, and whether the nftables workaround is in place. Prints a clear verdict. |
| `mitigate.sh` | DRY-RUN by default. Prints the exact package update + reboot steps and the nftables drop rule for inbound IPv4 TCP with IP options; only with `--apply` does it install/insert anything. |
| `detection/cve_2026_98432_kernel_oops.yml` | Sigma rule (syslog/auditd/journald): kernel oops / BUG / KASAN / panic lines naming `ip_options_build`, `ireq_opt`, `tcp_check_req` et al. — the "race fired" signal. |
| `detection/cve_2026_98432.yar` | YARA rules to sweep saved dmesg/kmsg dumps, kdump/vmcore exports and collected logs for the same trace signatures. |
| `detection/cve_2026_98432.rules` | Suricata rules: inbound IPv4 TCP carrying IP header options (`ipopts:any`, plus per-option rr/ts/lsrr/ssrr) — the attack-surface traffic the nftables drop blocks; IDS-only. Coverage caveat: `nop`-only options don't match. |
| `detection/hunt.md` | Hunt queries: Splunk SPL, Microsoft KQL, and plain grep/jq for fleet-wide kernel oops triage and vulnerable-kernel inventory. |
| `tests/` | `run_tests.sh` (validates every file here) + `test_version_logic.sh` (26 pinned cases for `check_exposure.sh`'s "LIKELY PATCHED" verdict, via a fake `uname -r`/`os-release`) + `fake_kasan_report.log` (clearly labeled test data, no exploit code). |

## Usage

```bash
# 1. Am I exposed? (read-only, safe anywhere)
./check_exposure.sh

# 2. What would change? (dry run, default)
./mitigate.sh

# 3. Apply the nftables reducing control + print patch/reboot plan
sudo ./mitigate.sh --apply

# 4. Detection: feed logs through the Sigma rule / YARA sweep, run the hunt queries

# 5. Self-check this kit on any Linux box (read-only, no root, no packets)
./tests/run_tests.sh            # syntax, dry-runs, --help/usage, Sigma/YARA/Suricata
./tests/test_version_logic.sh   # the version-verdict cases on their own
```

Both scripts take `-h`/`--help` and change nothing when given it. An unrecognised argument is a
usage error (exit 2) rather than a silent dry-run, so a typo can never be mistaken for "nothing
was done".

Exit codes: `check_exposure.sh` — 0 not exposed, 1 exposed or undetermined, 2 usage error.
`mitigate.sh` — 0 requested mode completed, 1 `--apply` could not proceed, 2 usage error.

Note the exposure check is conservative by design: a kernel is only called patched when a fixed
release **of its own series** is at or below it, so an unmapped series (e.g. a 7.3.x not yet in the
table) reports "exposed / verify manually" instead of guessing.

## Caveats on the nftables workaround

- It only **reduces** exposure: it drops inbound IPv4 TCP packets carrying IP header options,
  which closes the option-parsing path the UAF lives in — it does not patch the kernel.
- It can break legitimate traffic that uses IP options (rare on the internet, but record/route
  alert options, strict/loose source routing setups, some TAMP appliances use them).
- On OpenShift/kubernetes it does **not** cover pod-to-pod traffic (that bypasses the host input
  hook); node-to-node and host networking still benefit.
- It is a bridge until the reboot happens, not a replacement.

## What to prepare now (negative-day)

- The fix predates the wider-trigger news by ~2 months: anyone reading the diff has had the
  primitive since October. Treat "unpatched internet-facing Linux" as live risk, not backlog.
- Bug class: **RCU-protected option/parse data raced with socket free in network fast paths.**
  The NVD text itself flags a sibling issue with request socket migration — hunt kernel mailing
  lists (netdev, oss-security, stable changelogs) for further fixes in `ireq_opt` / request-socket
  handling, and expect the same pattern in other protocol fast paths (IPv6, DCCP, UDP early demux).
- Class-wide defenses that don't depend on a specific CVE: SYN cookies enabled
  (`net.ipv4.tcp_syncookies=1`), inbound IPv4 TCP with IP options dropped at the host firewall or
  upstream, kernel oops/KASAN alerting on network-stack symbols so the next race in this class is
  caught by telemetry instead of a post-mortem.

## Sources

- The Hacker News article (per investigation): https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html
- NVD record for CVE-2026-98432 (verified via CVE registry lookup this session): CVSS 9.8 CRITICAL,
  CWE-416, published 2026-10-15, not KEV, fix commits listed.
- Unconfirmed / not read in the source material: Horn's original Project Zero write-up, the Red
  Hat RHSA number, distro tracker pages, GitHub/Exploit-DB search (no PoC found ≠ no PoC exists).
