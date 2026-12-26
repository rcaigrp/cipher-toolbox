<!-- dive, 2026-12-12 17:36 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Merge DICOM Toolkit 5.23.0 — four unauthenticated flaws (decoder recursion, worklist/MPPS overflows, patient-identity corruption), CVE pending**

## What it is

oss-security disclosure posted today (~15:49 PST) by Abhinav Agarwal covering four flaws in the Merge DICOM Toolkit (C/C++ SDK, Merge Healthcare, an affiliate of Merative US, L.P.), triggerable by a DICOM peer without credentials:

1. **Decoder stack exhaustion (CWE-674)** — closed-source core library (mc3adv.so): `MCI_StreamToMessage` ↔ `EncodeTheValue` ↔ `OBOWroutine` recurse with no depth limit on undefined-length, Item-delimited sequences (~2.7 KB stack per cycle). One C-STORE with sequences nested ~3,500 deep crashes the process (5/5 reproductions; 3,000 deep returns success). **Fixed in 5.23.0 Patch 01 (COM-7115).**
2. **Stack overflow in worklist C-FIND (CWE-121)** — `work_scp.c`: `DisposeAttribute` always reads values as PN_LEN (65 bytes) regardless of VR, and `ProcessCFINDRQ` `strcpy()`s them into VR-sized stack buffers (17–34 bytes). 64-byte values overrun by 31–48 bytes; `_FORTIFY_SOURCE` builds abort in `__chk_fail`. **No fix listed.**
3. **Heap overflow in MPPS N-CREATE/N-SET (CWE-787)** — `RetrieveAndSetValue` runs a bounded `strncpy` then an unconditional `strcpy` (missing `else`) across 44 call sites; plus a size mismatch passing PN_LEN (65) for a SH_LEN (17) stack field. A 119-byte Patient's Birth Date corrupts `PATIENT_REC` and an adjacent list node; a second request faults. Reproduced under -O0/gdb with the licence check overridden; **no code execution demonstrated. No fix listed.**
4. **Patient identity corruption (CWE-696)** — MPPS writes patient name/ID/birth date/sex to the live heap *before* Modality validation; a rejected request leaves the writes in place, with no rollback and no failure response to the client (stale status is tested). A wildcard C-FIND first enumerates every scheduled patient. In-memory store; restart clears it. **No fix listed.**

**Scores:** researcher's own v3.1 assessment, **7.5 each** (AV:N/AC:L/PR:N/UI:N/S:U; A:H for 1–3, I:H for 4) — not NVD-scored. **CVE requested from CISA 2026-12-11, not yet assigned.**

## Attack vector & preconditions

- **Network, no auth, no user interaction.** DICOM peers are unauthenticated by design; anyone reaching the SCP's association port can trigger all four (port is deployment-specific).
- Findings 1–2: DoS. In the threaded `stor_scp` sample, a crash kills concurrent associations and refuses new connections.
- Finding 3: crash demonstrated; heap corruption across 44 call sites makes escalation *plausible but unproven*.
- Finding 4: silent integrity attack — enumerate the worklist, then corrupt a scheduled patient's name and blank birth date/sex (IDs and UIDs unchanged). Chainable with anything downstream that consumes the worklist (scheduling, modality prep). The author did **not** test an acquisition against the altered entry — clinical impact beyond data corruption is unconfirmed.
- Precondition: target runs a worklist/MPPS SCP or any decoder of peer-supplied datasets built from this toolkit.

## Who is exposed

- Tested on 5.23.0 Linux x86_64 (package `30-02518-00_DICOM_C_5_23_0_lnx64_008-91132`). `work_scp.c` is byte-identical in the 5.23.0 **Windows** package; same code paths in **5.22.0 for macOS**.
- Finding 1 is in the shared core decoder — any application decoding peer datasets through mc3adv is exposed.
- This is an **SDK**: real-world exposure = whatever vendor products embed it (imaging devices, PACS/RIS connectors, third-party medical software). The post doesn't enumerate downstream products — integrators must check their own bills of materials. Worklist SCPs typically sit on hospital imaging VLANs reachable by many peers (general context, not from the post).

## Exploitation status

- No CVE assigned → no KEV entry, no NVD score.
- **No public PoC referenced** in the post; the author reproduced all four locally (conditions as noted). No evidence of in-the-wild exploitation in the material — treat as unknown, not absent.

## Vendor / company response

- 5.23.0 **Patch 01** fixes finding 1 (COM-7115); the Patch 01 release notes do **not** list findings 2–4 as fixed. The post's sentence giving Patch 01's release date is cut off in the material — exact date unknown from what I have.
- CVE request filed with CISA 2026-12-11; still pending.

## Detection

No vendor IOCs exist yet. Standard for this class, treat as hypotheses to tune, not signatures:

- **Crash/restart telemetry** on SCP hosts: SIGSEGV/SIGABRT, `__chk_fail` aborts (Fortify builds), core dumps in worklist/store/MPPS services; repeated crash-restart cycles from one peer are the strongest signal for 1–3.
- **DICOM-level inspection (pcap or DICOM-aware monitoring):** C-STORE datasets with deeply nested undefined-length sequences; C-FIND/N-CREATE attribute values near or over VR limits; an association doing a wildcard C-FIND followed by N-CREATEs naming those patients (finding 4's telltale pattern).
- **Integrity hunt for finding 4:** reconcile worklist records against the RIS source of truth; alert on Patient Name / Birth Date / Sex changes not matched by a completed, successful transaction.

## Mitigation & patching priority

1. **Apply 5.23.0 Patch 01** (fixes finding 1); verify COM-7115 is in the release notes you deploy.
2. **Findings 2–4 have no fix** — the control is exposure reduction: restrict which hosts/AE titles may associate with DICOM SCPs (segmentation, firewall allowlists, gateway filtering where available). AE title is a filter, not authentication.
3. **Finding 4:** restart the SCP after suspected abuse to clear the in-memory store; add worklist integrity monitoring; treat orders whose demographics changed without a matching successful transaction as suspect.
4. **Downstream SDK users:** inventory embedded versions; ask vendors whether they ship `mc3apps` worklist/MPPS code and whether Patch 01 is in their builds; track the pending CVE.
5. **Negative-day prep:** run a lab test of Patch 01 and draft DICOM ACL changes now. When the CVE lands, every vendor shipping `work_scp.c` inherits the same unpatched gap.

## Researcher's take

- **Real-risk ranking:** finding 4 first — unauthenticated, silent, and it corrupts patient identity in a system that drives clinical workflows; even without a demonstrated wrong-patient acquisition, identity substitution with intact IDs is a patient-safety bug class, and the swallowed failure response makes it invisible to clients. Finding 3 second — a genuine heap overflow with 44 reachable call sites; no code execution shown (the trace needed -O0/gdb/licence override), so escalation stays "unknown," not "impossible." Findings 1–2 are DoS.
- Vendor engagement looks real (Patch 01, COM-7115), but the sample-app code being unfixed in the same release notes is the story.
- **What a bug hunter checks next:** (a) the VR-sized stack buffer + `strcpy` pattern in other `mc3apps` sample servers; (b) more missing-`else` bounded/unbounded copy pairs — 44 sites suggests the pattern is systemic; (c) other PN_LEN/SH_LEN-style size mismatches; (d) Windows and 5.22.0 macOS builds; (e) other products embedding the toolkit. Class-wide: C-based DICOM SDKs are full of VR-length constants that disagree — systematic mismatch auditing, DIMSE fuzzing with oversized/undefined-length values, and treating "validate-after-write" handlers as a bug class (transactional state semantics) is the defense that covers all four findings at once.
