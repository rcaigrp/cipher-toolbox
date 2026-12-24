-- Hunt queries: management-plane exposure class (run against your SIEM/EDR)
-- 1) Management-plane software processes running on hosts that also run workload services.
--    A hypervisor/backup/VPN service sharing a host with app workloads is the class precondition.
process where (process.name CONTAINS "vpxd" OR process.name CONTAINS "pg_bdbrs"
           OR process.name CONTAINS "acronis" OR process.name CONTAINS "pfclient"
           OR process.name CONTAINS "httpd" OR process.name CONTAINS "nginx")
  and host.os : "linux"
| summarize services = make_set(process.name) by host, bin

-- 2) Management ports bound on 0.0.0.0 (everywhere, not just LAN) — exposure inventory.
network where protocol IN ("tcp") and local_address IN
  ("0.0.0.0:443","0.0.0.0:8443","0.0.0.0:9392","0.0.0.0:8080","0.0.0.0:5985","0.0.0.0:3000")
| summarize by host, local_port, remote_address

-- 3) Auth-failure bursts against a management endpoint (pre-exploit recon, post-CVE scanning).
security where event_subtype="authentication_failed"
| stats count by src_ip, target, failure_reason
| where count > 20 and target CONTAINS ("/admin" OR "/cgi/" OR "/api/" OR "/manage")

-- 4) New local/admin accounts created within 24h on management hosts (post-RCE persistence).
user_account where event.action IN ("create","modify") and privileges CONTAINS "admin"
| where _time > now() - 24h

-- 5) Management-plane process reading other systems' credential stores (lateral recon).
process where (process.name IN ("bash","sh","powershell.exe","cmd.exe"))
  and file.target_path IN ("/etc/shadow","/root/.ssh/id_rsa","C:\\Windows\\NTDS\\ntds.dit")
| summarize by host, user, file.target_path