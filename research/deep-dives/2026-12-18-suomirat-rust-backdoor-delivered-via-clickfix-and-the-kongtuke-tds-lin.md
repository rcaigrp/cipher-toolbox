<!-- dive, 2026-12-18 10:33 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · SUOMIRAT — Rust backdoor delivered via ClickFix and the KongTuke TDS (lineage tracked by Elastic as REF1732)**

Sourcing note: this summary is based on the supplied The Hacker News article text, which reports on an Elastic Security Labs technical report by Daniel Stepanic and Jia Yu Chan. The supplied text contains no CVE identifier, so there is no CVSS score or CVE exploitation status to report.

## What it is

SUOMIRAT is described as a malicious loader DLL that decrypts, decompresses, and manually maps an embedded Rust agent into memory. Observed samples use a legitimately signed Embarcadero binary as the host executable that runs the loader DLL.

Elastic tracks the activity as **REF1732** and describes it as an evolution of a DLL artifact that Palo Alto Networks Unit 42 documented in August 2026. That earlier artifact was distributed through ClickFix and launched by DLL sideloading (`mozglue.dll`) using signed Mozilla Firefox binaries (`plugin-container.exe`).

The article attributes these capabilities to SUOMIRAT:

- Browser profile manipulation and C2 agent communication.
- A watchdog that spawns and manages child processes configured to spoof their parent process.
- Mutexes named `suomi_com_guard_` and `suomi_wd_guard_`, prefixed with the computer name, to help ensure only one instance runs.
- A worming module, persistence management framework, and Node.js monitoring component. The monitoring appears to look for NodeSnake and Interlock RAT implants. The article associates both malware families with ClickFix delivery and an extortion actor IBM X-Force tracks as Hive0163.

## Attack vector

The chain begins with KongTuke, a traffic distribution system that delivers ClickFix lures through compromised WordPress sites. It fingerprints visitors before loading the ClickFix element.

The article cites KKAA Solutions research from October 2026 describing a supply-chain compromise in which attackers altered JavaScript served by a trusted widget provider. The injected script served the lure and checked whether a visitor was logged in as a WordPress administrator. If so, the attackers could use that access to install the `wmedia-optimizer` plugin. The article says the plugin can inject JavaScript into visitors’ browsers, copy itself to the must-use plugin directory for persistence, and hide its presence from the site owner.

The compromised site can fetch KongTuke JavaScript from an external server using a Base64-encoded URL. Depending on the implant, the browser loads JavaScript directly from an external delivery host or through a first-party path such as `/asset-cache/fjs`, with the site proxying the request.

The ClickFix paste-and-run chain retrieves a bootstrap batch script from `/ue/c/<identifier>`. That script uses `curl` to retrieve a legitimate executable from `/ue/x/<identifier>` and the SUOMIRAT payload from `/ue/b/<identifier>`.

## Defensive implications

The described chain combines compromised websites, ClickFix social engineering, and DLL sideloading. Defenders can review web assets and trusted widget-provider integrations for unauthorized changes, investigate unexpected WordPress plugins and must-use plugins, and educate users not to paste commands from browser prompts. The supplied article text does not provide hashes, a complete IOC list, or enough detail to specify SUOMIRAT’s tasking protocol or the implementation of its worm and persistence features.
