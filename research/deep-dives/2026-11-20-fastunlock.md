<!-- dive, 2026-11-20 13:12 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · FastUnlock**

---

### What it is  
FastUnlock is an unpatched Windows zero-day technique that allows an attacker with physical access to a locked Windows machine to launch programs using a limited, non-administrative account (identified as `WSIAccount`) via the lock screen. It leverages Windows' built-in screen reader, Narrator, to navigate the lock screen and bypass authentication.

---

### Attack vector & preconditions  
- **Attack Vector**: Local/Physical access  
- **Authentication Required**: No (but requires access to a Microsoft account linked to the device)  
- **User Interaction**: Not required; the attack is fully automated via Narrator  
- **Chainability**: Could chain with other local privilege escalation methods if a user has logged in and left the machine unlocked or in a vulnerable state  

Preconditions:
- Physical access to a Windows machine  
- The target must have a Microsoft account accessible through lock screen recovery options  
- Narrator must be enabled (common default on many systems)  
- BitLocker may not prevent exploitation, as drive decryption often happens before the lock screen appears  

---

### Who is exposed  
- **Products**: Windows 10 and Windows 11 (specific versions unknown)  
- **Typical Deployments**: Laptops, desktops, shared or public workstations where physical access could occur  
- **Risk Factors**:
  - Machines with BitLocker enabled but no startup PIN  
  - Devices that automatically unlock drives via TPM  
  - Systems where Narrator is enabled  

No official list of affected versions has been published.

---

### Exploitation status  
- **In the wild**: No confirmed real-world use  
- **Public PoC**: Yes, a short GitHub post and video exist by researcher MSNightmare/Nightmare Eclipse  
- **KEV**: Not listed  
- **Ransomware / Malware**: No known linkage  

---

### Vendor / company response  
- Microsoft has not issued an advisory or patch yet  
- ThreatLocker independently confirmed the exploit  
- No official timeline for a fix is known  

---

### Detection  
- **Indicators**:
  - Unusual execution of programs from the lock screen  
  - Use of Narrator during lock screen sessions (check Event Viewer logs under `Microsoft\Windows\Windows Error Reporting`)  
  - Suspicious activity by account `WSIAccount`  
- **Logs to monitor**:
  - Windows Event Logs (Security, Application) for unexpected process launches or Narrator usage  
  - BitLocker and TPM logs for drive unlock behavior  

SOC query example (Event ID-based):
```text
EventID=4688 AND ProcessName="Narrator.exe" AND (CommandLine LIKE "%lock%" OR CommandLine LIKE "%screen%")
```

---

### Mitigation & patching priority  
- **Immediate Mitigations**:
  - Add a startup PIN to BitLocker on sensitive machines  
  - Disable Narrator or restrict its access in lock screen context  
  - Shut down or hibernate devices when not in use  
  - Implement strict physical access controls for shared or mobile devices  
- **Patch Status**: No patch available yet; monitor Microsoft advisories  

**Priority**: High – physical access risk, no fix yet

---

### Researcher's take  
This is a concerning local privilege escalation bypass that could be leveraged by attackers with physical access to a device. While it does not grant admin rights and requires specific conditions (Microsoft account, Narrator enabled), the ability to run programs from a locked screen is a significant privacy and data exposure risk — especially in environments where users leave devices unattended. A bug hunter might investigate how Narrator interacts with lock screen APIs and explore if this can be extended or abused further via other accessibility tools or Windows services.

---
