<!-- dive, 2026-11-27 03:40 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · SoftwareOK download and update compromise**

### What it is

The Hacker News reports that AhnLab found trojanized Q-Dir and DesktopOK installers distributed through SoftwareOK’s official download channel and during updates from previously legitimate installations. The modified installer launches the expected utility while fetching a Python remote access trojan (RAT). The RAT can execute commands and Python code, transfer files, capture screenshots, and report host information and installed security products.

### Attack vector & preconditions

Delivery is network-based. Execution occurs locally through the installer or update flow. A direct download requires execution of the installer. The report does not specify whether updates require a prompt, what privileges the installer runs with, or whether any authentication was involved in compromising distribution. Observed payload delivery depended on outbound access. The resulting foothold can support follow-on payloads and data theft, with impact bounded by the permissions available to the RAT.

### Who is exposed

Prioritize Windows endpoints that installed or updated these builds through SoftwareOK, including endpoints where the utilities were installed outside central software management.

- **Q-Dir** 12.83.0.0, 12.84.0.0, 12.85.0.0
- **DesktopOK** 12.82.0.0, 12.85.0.0

Use version matches to scope triage. AhnLab identified poisoned artifacts through SHA-256 discrepancies and added code. The supplied report lists no hash values or exposure window, so version inventory alone cannot establish which installer a host received.

### Exploitation status

AhnLab reported real-world malicious distribution through downloads and updates. The number of compromised hosts is unknown. The material identifies no CVE, public PoC, KEV listing, ransomware activity, or attributed actor. Chinese-language comments are insufficient for attribution.

### Vendor / company response

The Nov. 27 report relays AhnLab’s findings. It provides no SoftwareOK advisory, verified clean release, remediation timeline, or explanation of how installer replacement occurred.

### Detection

- **Network.** Search historical DNS and proxy logs for `mail.c1a2[.]top` and firewall or EDR network telemetry for `8.210.69[.]51` on TCP port `9876`. Correlate matches with install or update times.
- **Endpoint.** Hunt for `dsv2_py39_agent.7z` and `py_client_dsv2.py` in file and process telemetry. Review Task Scheduler operational logs or Security event 4698 where enabled. Look for Edge-like task names whose actions launch Python or reference the reported script. `7zr.exe` is a legitimate tool and gains significance when it appears alongside the archive, script, or network indicators.
- **Correlation.** Pivot from Q-Dir or DesktopOK installer and updater activity to archive extraction, Python execution, task registration, and outbound connections on the same host. This sequence can catch variants with different filenames or infrastructure.

### Mitigation & patching priority

**High priority wherever either utility is present.** Pause SoftwareOK downloads and updates and block the reported indicators. Isolate hosts with evidence of payload execution or persistence, preserve installers and endpoint telemetry, and scope follow-on activity before recovery. Reinstalling the utility can leave the RAT and its scheduled task behind. Resume deployment when a clean artifact can be validated against trusted release information.

### Researcher’s take

The update path puts existing installations in scope, and the expected utility can still open while the payload runs. Review how updaters authenticate packages before execution and whether the same release infrastructure serves other products. Prepare now by retaining installer hashes and update telemetry, enforcing package signature verification against approved publishers, and alerting on updaters that launch unexpected interpreters or register scheduled tasks.
