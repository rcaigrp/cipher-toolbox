<!-- dive, 2026-12-11 14:50 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · ZDI-CAN-37839 — NVIDIA, unpatched local code-execution class (CVSS 7.8)**

**What it is**
- A ZDI *upcoming* entry, not a CVE record. ZDI-CAN IDs are ZDI's internal tracking numbers. The feed item carries no CVE ID, and whether a CVE has been assigned or is pending **is not stated anywhere in the material** — that is unknown, not "none".
- What is actually known: vendor NVIDIA; CVSS 7.8 with vector `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`; discovered by Mat Powell of TrendAI ZDI; reported to the vendor 2026-12-11; ZDI deadline 2027-04-10 (~120 days). The feed item is stamped Dec 10 22:00 while the ZDI page lists 2026-12-11 — trivial offset, use the page.
- **Not stated in the material:** affected product, component, affected/fixed versions, CVSS version, whether an internal fix already exists.
- Context from the same page: **669 advisories pending public disclosure**; NVIDIA is a high-volume vendor on it.
- The vector is the textbook "local / no privileges / user interaction / full CIA" profile: someone does something and code runs with their rights. It is **not** an unauthenticated remote bug — nothing here is wormable over the network.

**Attack vector & preconditions**
From the vector string only (confirmed): local access required (AV:L); no privileges (PR:N) but user interaction required (UI:R); unchanged scope; full C/I/A, so impact is bounded by the account running the vulnerable component.
Inferences, **not confirmed**: most likely a parse/load-time bug — a malicious file, media asset or artifact opened by an NVIDIA component. Chainable with: phishing attachment or drive-by download delivering the file; trojanized installers or OEM bundles; removable media; malicious shared datasets or model files in ML workflows; and, after any initial access, as a local stepping stone. Whether it can reach SYSTEM/root depends on the affected component — unknown.

**Who is exposed**
Cannot be scoped by product or version from this material; only "NVIDIA" is named. Inventory now, because that is the bottleneck at disclosure: GeForce/game driver versions on endpoints; data-center driver plus fabric manager; GPU container stacks; any NVIDIA-shipped tool that opens untrusted files (media, models, containers, utilities); OEM software bundling NVIDIA components. Highest-bite deployments: shared/multi-user Windows workstations, kiosks and VDI where users run arbitrary downloads, AI/ML workstations loading third-party artifacts.

**Exploitation status**
Nothing in the material indicates in-the-wild exploitation, a public PoC, a KEV listing or ransomware use. ZDI states its customers get protective filters ahead of public disclosure — that is ZDI's claim, not independently verified.

**Vendor / company response**
None visible: no NVIDIA advisory or bulletin for this in the material. ZDI process: vendor contacted 2026-12-11, window to 2027-04-10, then coordinated disclosure. NVIDIA typically folds these into a security bulletin covering many issues at once — expect a batch release, not one advisory.

**Detection**
No IoCs, no product, no CVE → no signature or YARA is possible yet. What *is* supported for this class (parser bug → code execution) and can stand up today:
- **Crash telemetry as an exploit-attempt signal:** Windows Error Reporting / Application Error (EID 1000/1001) and Linux coredump/ABRT logs filtered on NVIDIA modules. Repeated crashes of the same module for the same non-privileged user is the classic pre-exploitation signal.
- Sysmon EID 1: NVIDIA-signed parents spawning cmd/powershell/wscript/mshta/rundll32/regsvr32, or writing to %TEMP%/%APPDATA%/ProgramData.
- Sysmon EID 7/8/10: unusual DLL loads into NVIDIA processes, remote threads into them, cross-process access with credential-access masks.
- Linux: auditd/eBPF execve rules on `nvidia*` binaries; writes to `/dev/nvidia*` by non-GPU processes.
- File provenance: scan files arriving via mail, browser or file shares before any NVIDIA tool opens them; alert on Zone.Identifier-marked downloads opened by GPU software.
- Hunt shape (adapt to your backend): `parent_image endswith "\nvidia*.exe"` AND child in a known LOLBin set. Keep it broad until a bulletin names the component.

**Mitigation & patching priority**
Medium-high as a class, not urgent as a single item — it needs delivery and impact is user-scoped.
1. Inventory (above) — the only thing that pays off fast.
2. Kill the delivery path: inspect attachments and untrusted downloads; app control (WDAC/AppLocker) plus ASR rules covering NVIDIA directories; stop users opening arbitrary files with GPU/media/AI tooling.
3. Least privilege: standard non-admin users cap a user-context exec.
4. Exploit protection on NVIDIA processes (DEP, ASLR, CFG, ACG, heap hardening) — degrades memory-corruption bugs class-wide, including variants nobody has reported.
5. Patch on disclosure inside your normal driver cycle; jump the queue only if the affected component turns out to be reachable from untrusted remote input or auto-updating.
6. ZDI customers: verify pre-disclosure filters are actually enabled — that is your only coverage right now.

**Researcher's take**
- The shape matters more than the entry. Five NVIDIA CVSS 7.8 entries reported to the vendor on 2026-12-11 by the same ZDI researcher — ZDI-CAN-37830, 37836, 37838, 37839 and 37847 — and the same page lists further NVIDIA entries from that researcher on earlier dates, including 2026-12-09. A same-day batch from one researcher is consistent with systematic fuzzing of one attack surface rather than unrelated finds. **The evidence cannot tell us which components are involved, whether these are distinct bugs or one bug family, or what the exact count of related reports is** — treat the batch as a signal, not a count.
- Practical consequence: expect one NVIDIA bulletin carrying many entries, and a fix likely covering a component family rather than one function. Defend the family, not the single entry.
- Where I'd look next in this class, once a component is named: every NVIDIA-shipped component that parses untrusted structured input — codec/media paths, model and serialized-artifact loaders, container/image unpackers, firmware and utility loaders — and the same code compiled for both Windows and Linux, since the Windows build usually draws more fuzzing attention. Also check whether the component is re-shipped inside OEM, camera, broadcast and cloud-instance images: those inherit the bug without inheriting the driver update path.
- AI angle: NVIDIA-adjacent tooling that loads third-party model artifacts is a growing local-exec surface, and deserialization of untrusted weights/graphs is a well-worn RCE class. Nothing in this material ties that to ZDI-CAN-37839 — but it is the first place I would look if the eventual bulletin names an AI/ML component.
- Negative-day prep: the useful work over the next four months is asset inventory, crash telemetry and file-provenance controls. When the bulletin drops you get hours, not days, to answer "which of my hosts run the affected component".
- Still unknown: product, component, affected versions, CVSS version, whether a CVE is assigned, whether an internal fix exists, exploitation status.
