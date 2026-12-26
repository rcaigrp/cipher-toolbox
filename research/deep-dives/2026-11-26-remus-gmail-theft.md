<!-- dive, 2026-11-26 07:45 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Remus Gmail theft**

**What it is.** GenDigital and Invoke RE independently attributed the advertised Gmail “zero-day” to a malicious Chrome extension posing as Google Sheets. It polls for unread mail about once a minute across up to 10 account slots and sends subjects, message bodies, sender addresses, and victim email addresses to its operators. Researchers observed it parsing attachment filenames. Attachment exfiltration was unconfirmed.

**Attack vector & preconditions.** The observed chain starts with local code execution. A native module installs an unpacked extension into a Chrome profile and enables Developer Mode. Gmail collection requires a signed-in session. Access stops when the session ends and resumes when the victim signs back in if the extension remains installed. The initial delivery method and any user interaction at that stage are unknown.

**Who is exposed.** Chrome profiles on Remus-infected endpoints are the priority, especially those used for sensitive or privileged Gmail accounts. Chrome is the only browser the analyzed module targets. The article describes the installation technique in the context of a Chrome 137 change, but gives no complete affected-version range.

**Exploitation status.** The seller began advertising the capability on Nov. 8. Hudson Rock reported customer evidence consistent with the pitch, and independent analysis later established the extension mechanism. The report does not establish campaign scale or document a public exploit PoC, a CVE, CISA KEV status, or ransomware linkage.

**Vendor / company response.** Chrome 137 removed the command-line extension-loading option discussed in the report. The analyzed installer used profile changes to load the extension. The article cites no Google advisory or Remus-specific patch.

**Detection.** Hunt managed Chrome inventories for unexpected unpacked extensions, especially a “Google Sheets” entry with a Google Docs Offline description and all-sites access. Correlate newly enabled Developer Mode with endpoint telemetry showing a non-Chrome process writing to the Chrome profile. Review outbound connections around the same time for recurring uploads. The article supplies no C2 domains, hashes, or extension IDs. Session revocation followed by a normal Gmail sign-in can coincide with resumed theft from the affected endpoint.

**Mitigation & patching priority.** Treat a matching installation as high priority. Isolate the endpoint, preserve browser and endpoint evidence, and eradicate the infostealer and rogue extension. Revoke sessions and rotate affected credentials from a clean device before restoring access. Scope potential mail exposure to every account used in the affected profile during the suspected dwell time. Keep Chrome current and enforce a managed extension allowlist with unpacked installs blocked where feasible.

**Researcher's take.** The bug class to investigate is local abuse of browser extension trust. Review whether other profile or extension-management paths can introduce unapproved code and whether enterprise policy still holds after profile changes. Prepare now by baselining approved extensions and alerting on new unpacked installs and unexpected Developer Mode changes.
