<!-- dive, 2026-12-07 00:57 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Patchwork espionage campaigns**

---

### **What it is**
Patchwork is an India-nexus threat actor, also known as Chinastrats, Dropping Elephant, Louse, Operation Hangover, Quilted Tiger, and Zinc Emerson. The article describes campaigns targeting organizations in Pakistan, China, and Sri Lanka. In Pakistan, spear-phishing targets primarily include government entities, telecommunications companies, and ISPs. The campaigns use compromised mailboxes and stolen legitimate documents as lures. In nearly all cases described, they culminate in BADNEWS, a backdoor with information-stealing and file-executing capabilities.

A reported infection chain is:
1. A phishing email delivers a usually password-protected RAR archive containing a malicious LNK file.
2. The LNK runs an obfuscated PowerShell command and displays a decoy document.
3. The command downloads a legitimate executable and malicious DLL, then creates a scheduled task.
4. The task runs the executable, which side-loads the DLL and runs BADNEWS.

BADNEWS has been used exclusively by Patchwork since 2015. It can execute commands, collect system information, take screenshots, log keystrokes, transfer files, and update itself. Forcepoint documented it in August 2016 in connection with the MONSOON campaign targeting Chinese nationals in Southern Asia.

---

### **Attack vector & preconditions**
- **Vector:** Spear-phishing from compromised mailboxes, using legitimate documents or password-protected RAR archives as lures.
- **User action:** The recipient must open the malicious LNK file.
- **Execution and persistence:** Obfuscated PowerShell displays a decoy document, downloads an executable and DLL, and creates a scheduled task that triggers DLL sideloading.
- **Other tools mentioned:** Quasar RAT, Brute Ratel C4, xRAT, NDiskMonitor, EyeShell, PGoShell, Protego, and VajraSpy.

---

### **Who is exposed**
- **Regions:** Pakistan, China, and Sri Lanka.
- **Targets specified:** Government entities, telecommunications companies, and ISPs in Pakistan. A Zong internal fiber-outage incident report was used as a decoy in one attack.
- **Systems:** The described chain uses Windows components including LNK files, PowerShell, scheduled tasks, and DLL sideloading.

---

### **Exploitation status**
- The article describes multiple espionage campaigns and BADNEWS deployments, but does not provide a count of confirmed victims or establish the number of affected organizations in the excerpt provided.
- No CVE is identified in the item.
- The article excerpt does not discuss a public exploit, KEV listing, or ransomware connection.

---

### **Vendor / company response**
- Group-IB published the report describing the campaigns. Its findings came from two exposed Patchwork workspaces; the excerpt provided does not specify what those workspaces contained.
- Forcepoint documented BADNEWS in August 2016 in connection with the MONSOON campaign.
- No vendor patches or advisories are described in the article excerpt.

---

### **Detection**
The article describes these behaviors to look for:
- Malicious LNK files in password-protected RAR archives, with the archive password embedded in the phishing message.
- Obfuscated PowerShell launched directly, through `cmd.exe` (sometimes via `conhost.exe`), or through `pester.bat`, including the wildcard pattern `p*s*ll.?x?`.
- Scheduled tasks masquerading as update services, including `GoogleReport`, `MicrosoftEdgeUpdateTask`, `GoogleUpdateTask`, and `GoogleErrorReport`.
- DLL sideloading and BADNEWS HTTPS command-and-control activity.

---

### **Mitigation & patching priority**
The article provides no patching guidance. Defenders can use the described chain to guide monitoring: inspect suspicious archive and LNK activity, PowerShell execution, scheduled task creation, and DLL sideloading. The article does not assess severity or assign a mitigation priority.

---

### **Researcher's take**
The report describes a phishing-to-LNK-to-PowerShell chain that establishes persistence through scheduled tasks and DLL sideloading. The article excerpt does not provide enough information to verify claims about additional target industries, password spraying, or the contents of the exposed workspaces.
