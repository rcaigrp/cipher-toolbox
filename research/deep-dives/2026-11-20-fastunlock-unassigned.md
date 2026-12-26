<!-- dive, 2026-11-20 13:04 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · FastUnlock (unassigned)**

---

### **What it is**

FastUnlock is an unpatched zero-day technique that allows a local attacker with physical access to a locked Windows machine to execute programs via the lock screen, using a limited account (not administrative). It leverages Windows’ built-in screen reader, Narrator, to navigate the lock screen and launch applications without authentication.

---

### **Attack vector & preconditions**

- **Vector**: Local / Physical  
- **Authentication required**: No  
- **User interaction**: None (automatic execution via Narrator)  
- **Chainability**: Does not chain into privilege escalation or encryption bypass; limited to running programs under a non-administrative account.  

**Preconditions**:
- Physical access to the machine.
- Microsoft account accessible through lock screen recovery options.
- Windows 10 or 11 (no official version list provided).
- Machine must be unlocked via TPM or similar mechanism (BitLocker with auto-unlock).

---

### **Who is exposed**

- **Products**: Windows 10, Windows 11  
- **Versions**: No official list; likely all versions supporting lock screen recovery and Narrator  
- **Deployments**:
  - Laptops and desktops with BitLocker enabled.
  - Shared or public computers where physical access is possible.
  - Machines without startup PINs or hibernation/shutdown controls.

---

### **Exploitation status**

- **In the wild**: No confirmed use.  
- **Public PoC**: Yes, disclosed by researcher "MSNightmare" / "Nightmare Eclipse" on GitHub with video demo.  
- **KEV**: Not listed.  
- **Ransomware**: Not linked to any known ransomware or threat actor campaigns.

---

### **Vendor / company response**

- **Microsoft**: No patch or advisory yet.  
- **ThreatLocker** confirmed the exploit works in their testing.
- No official timeline or guidance provided as of this report.

---

### **Detection**

Not formally supported by Microsoft or standard detection tools. Possible indicators:
- Unusual execution of programs from lock screen context (e.g., via Narrator).
- Suspicious Narrator process behavior during screen lock.
- Use of lock screen recovery options without user interaction.

**SOC Query Idea**: Monitor for `Narrator.exe` spawning processes with no logged-in user, or program executions from `C:\Windows\System32\` under non-admin context when machine is locked.

---

### **Mitigation & patching priority**

- **Priority**: Medium (physical access required; not a remote attack)  
- **Immediate actions**:
  - Enforce startup PINs for BitLocker on sensitive machines.
  - Shut down or hibernate devices when unattended.
  - Disable lock screen recovery options if possible.
- **Patch**: None available. Monitor Microsoft advisories.

---

### **Researcher's take**

This is a **low-to-medium risk** exploit, not due to its severity but because of the high barrier to entry: physical access and a Microsoft account tied to the device. It’s not a full system compromise but enables unauthorized execution in a limited user context. 

However, it does highlight gaps in lock screen design, particularly how Narrator can be used for unauthorized navigation and execution. Bug hunters should explore:
- Other built-in Windows tools (e.g., Ease of Access features) that might allow similar bypasses.
- Lock-screen recovery mechanisms in other OSes or platforms.
- Whether the flaw exists in server versions or only client OSes.

Not a zero-day to panic about, but one worth watching as more testing and public disclosure may reveal additional attack paths.
