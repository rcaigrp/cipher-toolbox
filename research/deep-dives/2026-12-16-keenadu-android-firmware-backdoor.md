<!-- dive, 2026-12-16 10:09 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Keenadu Android firmware backdoor**

### What it is
Keenadu is a backdoor reported in factory firmware and preinstalled Android apps on some low-cost tablets. The reported infection embeds in firmware and can inject into Zygote, causing it to run inside apps. The BSI says the malware can steal data and secretly enable cameras and microphones. The supplied material lists no CVE.

### Attack vector & preconditions
The reported route is a compromised firmware build or update, including some signed OTA updates. This is a supply-chain infection, not a described remote exploit. Once present, Keenadu contacts operator control servers; the material does not specify authentication requirements or the initial installation conditions for each affected model. The BSI says sinkholing prevents the operators from reaching devices or pushing malware over those connections. No further exploit chain is established here.

### Who is exposed
Potentially affected are devices running infected firmware or system launcher apps, including some low-cost tablet models. Sophos reported detections across nearly 50 models in 40 countries and named BLU and Ulefone examples; Alldocube has also been named in the research. Exact affected model and firmware lists are not provided here. A missing BSI warning does not establish that a device is clean, since it appears only when the malware contacts rerouted servers.

### Exploitation status
Keenadu has been found in the wild. Kaspersky reported more than 220,000 detections in its first ten months of 2026; that is vendor telemetry, not a count of devices reached by the BSI operation. The article gives no public PoC, KEV listing, or ransomware use.

### Vendor / company response
Since May, the BSI has used legally authorized sinkholing to reroute infected devices’ control traffic and show an on-device warning through the malware. The operation began after BSI orders to German internet providers under Section 16 of the BSI Act; the federal data protection commissioner approved it. The warning is informational and does not clean the device. Alldocube issued new firmware versions; Kaspersky said versions it reviewed were clean. The article provides no broader vendor response or complete model-by-model remediation list.

### Detection
- Treat a BSI Keenadu warning as evidence of infection. Its absence is not evidence of safety.
- Hunt firmware and system launcher images for the Keenadu components and Zygote injection behavior described in the February technical analysis. The material supplies no hashes, filenames, or network indicators, so signature-level queries cannot be specified from it.
- Review sinkhole contact records where available; the BSI says these include device details sent by the malware. The article does not provide query fields or indicators.

### Mitigation & patching priority
For a warned or suspected device, disconnect Wi-Fi and mobile data; do not use it for sensitive activity. From a separate trusted device, change passwords used on it. Ask the manufacturer for clean firmware for the exact model; install it, or replace the device if no clean update exists. Factory reset and ordinary Android antivirus scans do not remove this firmware-level infection. The BSI guidance considers a device clean after two days without a new warning following clean firmware installation.

### Researcher's take
Prioritize devices used for accounts, work, or sensitive data, especially where firmware provenance and update support are unclear. The key class is compromised firmware or preinstalled system components that gain execution inside Android’s app process model. Bug hunters and defenders should look across shared firmware build pipelines and launcher/system images, verify update signatures and provenance, and require manufacturers to publish exact affected and remediated firmware versions. A signed update alone does not establish a clean supply chain.
