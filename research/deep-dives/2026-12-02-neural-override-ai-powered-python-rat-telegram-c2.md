<!-- dive, 2026-12-02 07:31 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Neural Override (AI-powered Python RAT / Telegram C2)**

**What it is**
Neural Override is a Python-based Windows RAT controlled through Telegram, with an LLM backend that can plan attacks autonomously. Across observed builds it grew from an 8-command Telegram bot to a 61-capability framework (with one build, v9.2, packaged as a 214 MB Windows executable carrying 92 command tokens). Autopilot runs a background thread firing every ~300 seconds: it collects host state (hostname, OS, IP, running processes, disk usage), sends it to OpenRouter's free-tier API with a Ukrainian-language prompt listing all commands (including scada_attack and apocalypse), and asks the model to pick an attack plan; the returned JSON is executed via the same handle_command() dispatcher used for manual Telegram commands. A local Microsoft DialoGPT-medium fallback exists when OpenRouter is unavailable; responses are cached by MD5 hash. A separate module scada_commander.py is referenced for SCADA attacks but has not been found in the wild — the trigger framework exists in the files, but the ICS protocol-level code is unconfirmed.

**Attack vector & preconditions**
Windows local infection via execution; no CVE, no network-facing exploit. Requires user interaction/execution and, for autonomous operation, possession of the shared Telegram bot token, operator chat ID, and (from Build 2 onward) the shared OpenRouter API key — none of which were rotated across the timeline. Chainable with manual Telegram commands (ransomware, DDoS, credential theft, persistence) and the unconfirmed SCADA/ICS module.

**Who is exposed**
Windows hosts executed with Neural Override — no fixed product version or patch. Strategically, industrial/SCADA environments: the codebase contains scada_attack/apocalypse and CISA advisory AA26-231A warns actors are using AI to generate exploit scripts against PLCs. The RAT is OS-oriented to Windows, so ICS exposure comes from the scada_commander.py path, not from the RAT itself.

**Exploitation status**
In the wild, five "builds" over roughly a month (the excerpt's build table shows six rows, dates 2026-07-08 to 2026-08-08). No CVE, no KEV, no public PoC. Functional parts: ransomware (RSA-2048 key pair + 256-bit AES key; encrypts user-home files with listed extensions), DDoS flooding, credential theft, persistence. The ransomware paragraph truncates mid-sentence ("wraps the AES key with the RSA public key using Optimal Asymmetric Encryption Padding …"), so final encryption details are not fully confirmed. Stub-heavy: ~27 of 61 capabilities are stubs (send_msg status returns or runtime LLM delegation); 13 delegate to the LLM at runtime, including polymorph_virus(). The 19→61 capability jump in under 24 hours and LLM-style artifacts (duplicated stdlib imports, an evolve_bot() loop that sends the first 8,000 chars of its own source to the LLM and overwrites itself with the result, placeholder-style names like quantum_c2/drone_hack/zigbee_hack) point to LLM-assisted generation — an analyst inference, not proof of a specific human.

**Vendor / company response**
Unit 42 / Palo Alto Networks published the analysis; no patch exists (no CVE). Recommendations cited: Advanced WildFire, Cortex Agentic Endpoint Security, Cortex XDR/XSIAM, Device Security, Idira (EPM, SIA, IoT Security), and the broader CISA AA26-231A guidance. Analysts suggest treating the shared token/key/chat ID as compromised and consulting Unit 42 IR.

**Detection (as supported)**
Hunt for Telegram bot-token strings and OpenRouter API keys in .py/.pyc sources and executables; DNS/egress to OpenRouter from Windows hosts; ~300 s autopilot timers alongside host-state collection; executables with "NEURAL OVERRIDE"-style banners or bundled HuggingFace model stacks/anti-analysis gating; RSA/AES key generation plus mass user-home encryption; scada_commander.py imports; MD5-hash-cached AI responses. Class-wide complements (EDR persistence/encryption rules, OT monitoring, LLM-API egress filtering) are reasonable but not all from the excerpt.

**Mitigation & patching priority**
No patch to apply. Rotate/hunt the Telegram bot token, operator chat ID and OpenRouter key; hunt for scada_commander.py and Build-5-style 214 MB executables; block LLM-API egress at the perimeter; segment and monitor PLC/OT networks per AA26-231A; deploy EDR with ransomware/persistence coverage on Windows; verify Home-directory-encryption behavior and ICS traffic.

**Researcher's take**
Real as a capability amplifier, not yet a proven large-scale SCADA kill: the functional core (ransomware, DDoS, cred theft, persistence) works; ~half the codebase is stubbed or LLM-delegated; the SCADA module is unconfirmed. The 19→61 jump in under a day is the reason to act now — the functional-to-credible gap collapses fast. Next to look at: the unfound scada_commander.py from samples/channels; evolve_bot()'s self-modification loop as a second-order prompt-injection failure mode; and whether free-tier OpenRouter reliability sustains the 300 s autopilot. Class-wide defenses (egress filtering to LLM APIs, PLC/OT segmentation, EDR encryption/persistence, token rotation) beat one-off CVE responses.
