# Class-wide behaviour detections

## Sigma-ish pseudo-rules (adapt to your SIEM)
1. Unauthenticated/unexpected connection to PLC online-service port (e.g. 801 for CODESYS online services / per vendor) from hosts outside the engineering VLAN.
2. Unexpected engineering/debug session originating from an unexpected host toward PLC/runtime services.
3. Repeated short-lived connections to the online channel from a single host, or connection then immediate tear-down (scan/probe pattern).
4. Redundancy/safety config write from an unexpected source or session.
5. New/unknown binary protocol traffic toward PLCs.

## Hunt queries (pseudo)
- SELECT src,dst,dest_port,count(*) FROM netflows WHERE dst IN (plcs) AND dest_port IN (online_service_ports) GROUP BY src HAVING count(*) > threshold OR src NOT IN (engineering_hosts)
- SELECT * FROM auth_logs WHERE service IN (plc_online, engineering) AND NOT src IN (authorized_engineers)

## Network (Suricata/flow) guidance (conceptual, not CVE-specific)
- Alert on new/unexpected 5-tuple to PLC online-service ports.
- Alert on connection to PLC port followed by write commands outside maintenance windows.
