# Class-wide detections: improper authorization in management/backup planes

Sigma-style pseudo-query (host/auditd + app logs):
- count of requests to backup/management endpoints by same source IP across many object IDs in a short window
- failed authorization responses (4xx) concentrated on backup endpoints from one account/IP
- successful reads of backup metadata/files by non-administrative users

YARA/behavioral (file inventory checks, non-invasive):
- look for backup plugin configs/secrets readable by non-root users (mode >=0644 on plugin configs/keys)
- look for backup service running with over-broad network binds (0.0.0.0) or listening on public interfaces

Suricata (network, read-only detection):
- alert on backup-service admin ports (e.g. 2086/2087, 8443 with backup paths) exposed beyond admin VLAN
- alert on anomalous large outbound transfers from backup-plane hosts to non-backup destinations

Hunt queries (audit log / access log):
- SELECT endpoint, user, src_ip, count(*) FROM backup_access WHERE endpoint LIKE '%backup%' GROUP BY 1,2,3 HAVING count(distinct object_id) > N
- failed authorization responses with prior 200 successes on the same object (authz gap)
