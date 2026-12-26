<!-- dive, 2026-12-15 15:37 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Backdoor.Win32.Agent.amt / FTP port-bounce scan (MVID-2026-0706; no CVE)**

## What it is
Malvuln describes a PE32 Windows backdoor in the Agent family that runs an FTP server on TCP 2121. The advisory says a third party who logs in can abuse FTP `PORT` commands to use the infected host for Nmap bounce scans. It gives sample hashes and TTP Network Service Discovery (T1046).

## Attack vector & preconditions
Remote access to the FTP service and successful login are required. The PoC uses `malvuln:13`; whether those credentials are hardcoded, configurable, or specific to the demonstration is unknown. The advisory does not describe the infection vector or user interaction needed to infect a host. It demonstrates scanning targets through the FTP bounce mechanism; further chaining is not established.

## Who is exposed
Windows hosts infected with this malware and reachable on TCP 2121. The advisory gives no affected Windows versions, prevalence, or distribution details. A scanned target is exposed to probing; the infected host is used as the scan relay.

## Exploitation status
The advisory includes a public Nmap PoC. The supplied material gives no evidence of in-the-wild use, KEV status, or ransomware association. Its example output is dated 2024-02-16, so it does not establish a fresh demonstration against the sample.

## Vendor / company response
No vendor, patch, or vendor response is identified. This is a report about a backdoor capability, not a CVE with a stated patch. Malvuln lists disclosure date 12/14/2026; the Full Disclosure archive lists Dec 15.

## Detection
The advisory supplies the sample's MD5 and SHA256, TCP port 2121, the FTP banner `220 Welcome To mybr Ftp!`, and an Nmap bounce-scan example. These can serve as investigation pivots; the material does not establish their uniqueness or provide validated detection rules. Review host and network telemetry for the service and outbound scan activity, and confirm findings against the hashes and sample behavior.

## Mitigation & patching priority
No patch is identified. Treat a matching host as potentially compromised: investigate and contain it under your incident-response process, and restrict unnecessary access to TCP 2121 and outbound connections while investigating. The advisory provides no severity score, so a priority cannot be determined from this material alone.

## Researcher's take
The reported impact is that an authenticated user of the backdoor's FTP service can use the infected machine to conduct port-bounce scans, obscuring the operator's apparent source. The material does not show broader compromise of scan targets. Next, establish how credentials are obtained, whether `PORT` requests are limited, and whether the described behavior reproduces on the sample.
