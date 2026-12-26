<!-- dive, 2026-11-23 03:51 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Medical imaging AI upload path traversal**

### What it is

Help Net Security, citing Amazon Threat Intelligence, reports that Cairn agents exploited a previously unknown upload flaw in an open-source medical imaging AI application. The flaw let them write files outside the intended upload location. In a later session, arbitrary file write led to code execution as root. The supplied report gives neither the application name nor a CVE ID.

### Attack vector & preconditions

The attack was network-based and used an upload API. The report does not establish whether the endpoint required authentication. No victim interaction was reported. Code execution depended on the service being able to write into a location used by the Python runtime. The resulting process ran as root in the reported deployment. The report does not establish host-level access outside the application environment.

### Who is exposed

Universities and research labs should identify reachable medical imaging AI services that accept uploads and launch training jobs. The product and affected versions are unknown, so those features are inventory leads. Prioritize deployments where the upload service can write to application or runtime directories.

### Exploitation status

Amazon reported exploitation in the wild at one East Asian university. It suspected reuse of the same flaw at a second university. The supplied material establishes no public proof of concept, CISA KEV listing, or ransomware link for this flaw. Amazon assessed a Chinese nexus from the exposed Cairn instance and its records.

### Vendor / company response

The campaign reportedly began September 8, 2026. Help Net Security published its account November 23. The supplied material gives no vendor advisory, patch, fixed version, or disclosure timeline. [Help Net Security](https://www.helpnetsecurity.com/2026/11/23/cairn-ai-agents-autonomous-attacks/)

### Detection

- Correlate upload requests with file creation or modification outside approved upload directories. Where filenames are logged, hunt for absolute paths and parent-directory components after normalizing the logged values.
- Correlate application writes to Python startup or package directories with subsequent training workers and unusual outbound connections. A write by the upload service into a runtime directory is a stronger containment signal than a suspicious filename alone.
- Review API gateway, application, endpoint, and network logs together. The report supplies no reusable attacker IPs or file hashes.

### Mitigation & patching priority

Treat a reachable upload service with write access to runtime directories as high priority. Restrict access or disable uploads where feasible, run upload and training workers without root, make runtime directories read-only, and limit worker egress. If you find unexplained runtime writes or worker connections, isolate the workload and preserve logs and filesystem evidence. Apply a vendor fix when the product and fixed version are confirmed.

### Researcher's take

The reported agents went from API discovery to arbitrary file writes in about 11 minutes after hours of failed attempts elsewhere. Review adjacent upload, archive extraction, and model import handlers for the same trust-boundary mistake. Prepare now by proving that upload workers cannot write outside dedicated storage and rehearsing workload isolation when monitoring detects a write into a runtime directory.
