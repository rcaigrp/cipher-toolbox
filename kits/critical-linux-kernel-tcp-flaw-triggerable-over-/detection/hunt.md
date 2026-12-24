# Hunt queries — CVE-2026-98432 (Linux IPv4 TCP UAF, `ip_options_build()`, CVSS 9.8)

The race leaves two kinds of traces: **(a)** hosts that are unpatched (the
population at risk), and **(b)** the rare host where the race actually fired
(a kernel oops / KASAN report naming the IPv4 options path). Hunt both.
There are no malware IOCs — this is a kernel bug, not an implant.

Field names below are generic; map them to your SIEM's schema (Splunk
`source`/`_raw`, Elastic ECS, etc.) before deploying.

---

## 1. Splunk SPL — kernel oops / KASAN reports naming the vulnerable path

```spl
index=linux (source IN ("*syslog*", "*journald*", "*audit*", "*dmesg*") OR sourcetype IN ("syslog", "linux:audit"))
("ip_options_build" OR "ireq_opt" OR "inet_opt" OR "tcp_check_req" OR "inet_sock_destruct"
 OR "tcp_v4_syn_recv_sock" OR "ip_build_and_send_pkt" OR "tcp_v4_send_synack")
("BUG: KASAN" OR "use-after-free" OR "kernel BUG" OR "general protection fault"
 OR "Kernel panic" OR "Call Trace" OR "RIP:")
| stats count min(_time) AS first_seen max(_time) AS last_seen
        BY host sourcetype
| eval unpatched_hint = 'host'   // join against kernel-version inventory here
| sort - count
```

Triage: any hit on a host **not** in the patched-kernel inventory → assume the
race fired: preserve `dmesg`/vmcore, isolate if the host is internet-facing,
patch + reboot. On patched hosts, most likely benign or old (pre-patch) data.

## 2. Splunk SPL — inventory query: Linux hosts on vulnerable kernels

Run against any host-inventory index (osquery, salt, ansible facts, asset
DB). Vulnerable = major.minor below the fixed stable line, or on the fixed
line but below the fixed release. Fixed upstream stables:
**5.10.272, 5.15.223, 6.1.190, 6.6.159, 6.12.113, 6.18.56, 7.2.10** (mainline 7.3).

```spl
index=inventory sourcetype IN ("osquery:*", "*kernel_info*", "linux_facts")
_OS IN ("Linux", "ubuntu", "debian", "rhel", "centos")
| eval k = 'kernel_version'
| eval exposed = case(
    like(k, "5.10.%") AND NOT like(k, "5.10.27%") , 1,
    like(k, "5.15.2%") AND k < "5.15.223", 1,
    like(k, "6.1.%")  AND k < "6.1.190",  1,
    like(k, "6.6.%")  AND k < "6.6.159",  1,
    like(k, "6.12.%") AND k < "6.12.113", 1,
    like(k, "6.18.%") AND k < "6.18.56",  1,
    like(k, "7.2.%")  AND k < "7.2.10",   1,
    1)
| where exposed = 1
| stats values(kernel_version) AS kernels BY host
| sort host
```

Caveat: string ordering of `k < "5.15.223"` is wrong for e.g. `5.15.99`; do
the real comparison in your inventory tool (semver), or run the kit's
`check_exposure.sh` (it uses `sort -V`) per host. This SPL is a sketch to get
the population, the script is the ground truth.

## 3. Microsoft KQL — Defender for Endpoint / Linux machines

```kql
// Kernel version on Linux hosts (DeviceInfo). Vulnerable = below fixed stables.
DeviceInfo
| where OSPlatform == "Linux" and HasAmpFile == true   // replace with your table
| extend k = tostring(Platform)
| where k !in ("5.10.272","5.15.223","6.1.190","6.6.159","6.12.113","6.18.56","7.2.10","7.3.0")
// Then join against per-host `uname -r` collection (DeviceProcessEvents):
DeviceProcessEvents
| where FileName =~ "uname" and ProcessVersionInfoOriginalFileName =~ "uname"
| extend uname_r = tostring(AdditionalFields.uname)
| project DeviceName, uname_r, Timestamp
```

KQL version comparison is awkward; export the list and compare with
`sort -V` / semver tooling, or use the kit's `check_exposure.sh` fleet-wide
via your config-management runner (it is read-only).

## 4. Plain grep / jq — on-host and log-shipper hunts

```bash
# On a Linux host, current boot (read-only):
sudo dmesg | grep -E "ip_options_build|ireq_opt|inet_opt|tcp_check_req|inet_sock_destruct|tcp_v4_syn_recv_sock" |
  grep -E "BUG: KASAN|use-after-free|general protection fault|kernel BUG|Call Trace|RIP:"

# Previous boots (systemd-journald):
sudo journalctl -k -b -1 -g "ip_options_build|BUG: KASAN|use-after-free|general protection fault"

# kdump / crash captures:
sudo grep -rEl "ip_options_build|CVE-2026-98432" /var/crash/ 2>/dev/null

# Log-shipper side (jq over journald JSON exports, one JSON object per line):
journalctl -k -o json 2>/dev/null | jq -r 'select(.MESSAGE | test("ip_options_build|ireq_opt|inet_opt")) | .MESSAGE' |
  grep -E "KASAN|use-after-free|general protection fault"
```

## 5. Network-side correlation (pairs with `detection/cve_2026_98432.rules`)

The Suricata kit rules flag **inbound IPv4 TCP carrying IP header options** —
the attack surface, not an exploit. Watch for:

- Any volume of such packets toward a specific unpatched host (the kit rules'
  sids 20269843/20269844) **combined with** a subsequent kernel oops on that
  host (queries 1/4 above). Either alone is weak; together, escalate.
- Splunk example (ES/Suricata schema mapped):

```spl
index=suricata signature_id IN (20269843, 20269844)
| stats count BY dest_ip
| where dest_ip IN (<unpatched_host_ips_from_query_2>)
```

## What a positive hunt means

| Signal | Meaning | Action |
|---|---|---|
| Kernel oops naming `ip_options_build` et al. on unpatched host | Race may have fired | Preserve vmcore/dmesg, isolate internet-facing hosts, patch+reboot NOW |
| Suricata 20269843/44 traffic to unpatched host | Attack surface being touched | Prioritize that host in the patch wave; keep nftables drop up |
| Unpatched kernel in inventory | Exposed population | Patch + reboot (only complete fix) |
| Patched kernel + oops naming the symbols | Likely different bug or pre-patch data | Normal kernel-crash triage |
