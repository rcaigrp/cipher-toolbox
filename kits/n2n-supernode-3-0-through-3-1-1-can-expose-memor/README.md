# n2n Supernode Memory Exposure / Code Execution Vulnerability (CVE-2026-136404)

This defensive kit addresses a critical vulnerability in n2n supernode versions 3.0 through 3.1.1 that may allow remote memory exposure or code execution without authentication.

## What This Kit Does

This kit provides:
- A check script to detect if your system is running an affected version
- Hardening guidance to restrict UDP access to authorized peers
- Detection rules for logs, files, network traffic, and hunting queries

## Who Is Exposed

Systems running n2n supernode versions 3.0 through 3.1.1 with UDP ports exposed to untrusted networks.

## How To Use

1. Run `check_exposure.sh` to verify if your system is affected
2. Review the mitigation guidance in `mitigate.sh`
3. Deploy detection rules as appropriate for your environment