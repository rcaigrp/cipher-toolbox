<!-- dive, 2026-11-21 04:20 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · MONAI Label upload path traversal**

**What it is**

A path traversal flaw in MONAI Label’s file upload function lets a remote caller write outside the intended upload directory, within the service account’s filesystem permissions. SecurityWeek reports that Amazon observed an arbitrary file write lead to root-level code execution on one university server.

**Attack vector & preconditions**

The attacker needs network access to the upload endpoint. Authentication is off by default, and exploitation requires no user interaction. The write can lead to code execution if the service can modify files that another process loads as code. A compromised host can also provide access to internal networks if segmentation allows it.

**Who is exposed**

The reported advisory covers MONAI Label 0.8.5 and earlier. Prioritize internet-reachable instances, then research and medical imaging deployments reachable from shared campus networks or adjacent workloads. Check the effective authentication settings and service privileges on each instance.

**Exploitation status**

Amazon reports in-the-wild exploitation during a roughly 48-hour September campaign targeting university IPs in East Asia outside mainland China. Records from an exposed Cairn instance showed operator-directed agents going from API mapping to arbitrary writes in about 11 minutes on one target. Amazon inferred that the same flaw enabled a tunnel into a second university. It assessed zero-day status with high confidence and attributed the activity to an unidentified China-linked actor with moderate confidence. The supplied material gives no CVE ID, CVSS score, public PoC, KEV status, or ransomware link.

**Vendor / company response**

Amazon detected the activity in September. SecurityWeek reported on November 21 that MONAI Label maintainers had published a critical advisory that week and prepared a fix for the next release. The report gives no fixed version or release date and does not establish when the maintainers were notified. [SecurityWeek](https://www.securityweek.com/amazon-china-linked-hackers-ai-agents-exploited-medical-software-zero-day/)

**Detection**

- In reverse-proxy and application logs, look for bursts of API discovery followed by uploads from the same source. Where upload metadata is logged, flag parent-directory components or absolute paths in submitted filenames.
- In endpoint telemetry, hunt for the MONAI Label service writing outside approved upload and cache directories. Correlate unexpected writes with shell processes descended from the service and outbound connections to unfamiliar destinations. Check east-west flows from suspect hosts for new connections to internal systems.
- The report supplies no IPs, hashes, or request signatures. These are behavioral leads that need local validation.

**Mitigation & patching priority**

Treat reachable affected instances as urgent. Restrict access immediately to approved clients, enforce authentication, and disable uploads where feasible. Run the service without root, limit writable paths to dedicated data directories, and restrict outbound and east-west traffic. Deploy the fixed release once its version is confirmed in the maintainer advisory. If telemetry shows suspicious writes or execution, isolate the host, preserve evidence, and investigate before returning it to service.

**Researcher’s take**

Default unauthenticated access, observed exploitation, and root execution make exposed deployments a high priority. The 11-minute window illustrates how quickly operator-directed agents can turn discovery into impact on a reachable target. Review other file-handling paths and sibling services for user-controlled paths, symlink handling, and writable code directories. Prepare now by inventorying annotation services, validating their write boundaries, and confirming the SOC can correlate upload, file, process, and network events.
