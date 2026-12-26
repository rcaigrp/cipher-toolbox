<!-- dive, 2026-12-01 00:56 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · AI-assisted lattice cryptanalysis: breakthrough, but not an RSA break (no CVE)**

**What it is**
The SANS ISC diary (Dec 01, 2026) reports that Anthropic’s research produced a new quantum algorithm for certain problems related to structured lattices, which underpin ML-KEM and ML-DSA. It is asymptotically faster with respect to one parameter, but needs significantly more computational resources than previously known attacks for the standards’ parameter sets. The article says even 2^1000 quantum operations would be insufficient against ML-KEM-512 or ML-DSA-44. It is not an RSA break.

**Attack vector & preconditions**
The article describes a cryptanalytic result, not a software vulnerability or an attack demonstrated against deployed systems. It gives no network or local attack path, authentication requirements, or user-interaction conditions.

**Who is exposed**
The findings concern the mathematical problems behind ML-KEM and ML-DSA. The article says their immediate significance for an infrastructure security specialist is close to zero given the resource requirements. It does not identify affected products or deployed systems.

**Exploitation status**
The item gives no CVE and reports no exploitation against systems. It does not provide a PoC or KEV status; those details are unknown from the supplied article.

**Vendor / company response**
The article says Anthropic had shared the research with a number of cryptographers by Nov 16 and later published its findings. It refers to an initial CIRG assessment and the 2^1000 estimate. The supplied text does not state that CIRG recommended a particular migration action.

**Detection**
The article describes no active attack or detection method. It does not prescribe SOC monitoring or inventory work.

**Mitigation & patching priority**
The article reports no urgent patch or mitigation. Its closing discussion is truncated, so any further recommendations in the full article are unknown. It cautions against treating a significant cryptographic result as an immediate increase in risk to current systems.

**Researcher's take**
The article’s central point is to distinguish a cryptographic research breakthrough from an immediately exploitable security threat. It describes rumors that the work had broken RSA-2048, then says the published findings concerned structured lattices and had nothing to do with RSA. The article also places this in the broader context of AI-assisted research, while warning that rumors and headlines can overstate what a result means for practical security.
