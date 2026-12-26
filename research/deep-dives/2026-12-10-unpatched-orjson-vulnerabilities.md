<!-- dive, 2026-12-10 17:50 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Unpatched orjson vulnerabilities**

### What it is · Attack vector & preconditions
The disclosure reports vulnerabilities in `orjson`, a Python JSON library, that can allow arbitrary code execution during serialization of untrusted data and alteration of what an application reads when parsing untrusted JSON. Trail of Bits and OpenAI each demonstrated code execution in tests. The supplied material does not specify the exact attack vector, required access, user interaction, or chaining conditions.

### Who is exposed
The article identifies orjson 3.13.0, all 3.12.x and 3.11.x releases, and versions back to at least 3.10.6 as affected; older releases may also be vulnerable. Exposure depends on applications using orjson on untrusted data paths. The disclosure estimates roughly 3,000 direct and 17,000 indirect package dependents, with around eight million downloads per day.

### Exploitation status
No in-the-wild exploitation, public exploit, KEV listing, or ransomware use is reported in the supplied material. Code execution was demonstrated in testing by both research teams. No CVE identifier is provided.

### Vendor / company response
Trail of Bits says it contacted the maintainer twice starting August 6, 2026; OpenAI and CERT also attempted contact. The Python Software Foundation’s Seth Larson received one reply and followed up several times. The maintainer released two versions without fixing the reported issues. There is no patched upstream release, according to the disclosure.

### Detection
The material provides no specific indicators or logs. Inventory Python dependencies and identify services that use orjson to serialize or parse untrusted input. Review application logs for unexpected behavior around those operations, but the disclosure supplies no reliable signature or query for confirming exploitation.

### Mitigation & patching priority
Treat as high priority wherever untrusted data reaches orjson. Migrate to Python’s standard-library `json` module or `pydantic_core` if compatible. If migration cannot happen immediately, the researchers recommend their temporary fork, `meteorjson`, while planning a longer-term move. Do not downgrade: older versions may also be affected.

### Researcher's take
The reported serialization impact makes this a potentially severe dependency risk, but the supplied disclosure lacks technical details needed to assess precise reachability and exploit conditions. Variant hunting should examine other native JSON serialization and parsing paths for unsafe handling of untrusted objects or data. Prepare now by mapping direct and transitive dependencies, tracing untrusted inputs into orjson calls, and testing a migration or temporary-fork path.
