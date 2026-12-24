# Hunt queries — SMB signing/session-integrity class

Map to your SIEM (KQL/Splunk shown; adapt). All queries look for the *preconditions and
side effects* of the class, not one CVE.

## 1. Coerced machine-account authentication (PetitPotam class)

KQL (SecurityEvents):
```
SecurityEvent
| where EventID == 4624 and AccountType == "Machine" and LogonType == 3
| where Computer !startswith "DC"
| summarize count() by Account, TargetComputerName, SourceNetworkAddress
| where count_ > 5
```
Splunk:
```
index=wineventlog EventCode=4624 AccountType=Machine LogonType=3
| stats count by Account, ComputerName, IpAddress
```
Anything other than DCs/file servers appearing here is a coercion or relay indicator.

## 2. NTLM where Kerberos should be (relay enabler inventory)

```
SecurityEvent
| where EventID == 4624 and LmPackageName == "NTLM" and LogonType == 3
| summarize count() by Account, Computer, TargetComputerName
| where Account !endswith "$"
```
Goal: drive NTLM to zero on server-to-server traffic. Every NTLM session is a future
relay/coercion victim.

## 3. SMB 445 flows crossing segment boundaries (interception precondition)

```
CommonSecurityLog
| where DestinationPort == 445
| summarize bytes = sum(SentBytes+ReceivedBytes) by SourceIP, DestinationIP
| where SourceIPPrefixMatchesSegmentBoundaryList   -- your segmentation list
```
Any workstation→server 445 flow that traverses an "untrusted→file VLAN" path is exactly
the vantage point CVE-2026-126983's MITM needs.

## 4. SMB session-bind / multichannel anomalies (nonce-reuse window)

Samba logs: repeated `session setup` entries with signature errors, or `bind` right after
reconnects:
```
index=samba ("session setup" OR "bind") signature
| stats count by host, user, src_ip
| where count > 20
```
Windows: Sysmon 5156 with repeated short-lived 445 connections from one host to one server
(bind churn):
```
Sysmon
| where EventID == 5156 and DestinationPort == 445
| summarize conns = dcount(DestinationIsServerName), dur = percentiles(Duration, 90) by SourceIp, Image
```

## 5. Hosts still negotiating signing-without-encryption

PowerShell (run on servers, read-only):
```powershell
Get-SmbServerConfiguration | Select EnableSecuritySignature,RequireSecuritySignature,EnableEncryption
Get-SmbConnection | Select ServerName,Dialect,Signed,Encrypted
Get-SmbServerConfiguration | Select EnableSMB2Protocol,EncryptData
```
Signed=true, Encrypted=false on sensitive shares = interception gives forgery rights
(that's the CVE-2026-126983 exposure shape).

## 6. AD CS / coercion chain preconditions (if AD CS exists)

```
Get-ADCSAuthorizationPolicy | ? { $_.CertificateEnrollmentPolicy -match 'Machine|Low' }
```
(Use your own ADCS cmdlets; the point: machine-account templates + coercible services =
PetitPotam→ESC chain. Hunt for template ACLs granting Enroll to Domain Computers/Authenticated Users.)

## 7. Samba version inventory (patched-side check)

```
smbd -V   # must be 4.25.3 / 4.24.10 / 4.23.14+ per CVE-2026-126983 record
```
Anything older on a reachable segment: patch or firewall 445 now.
