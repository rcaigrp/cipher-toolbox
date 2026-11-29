# Radware Cloud WAF Management API Exposure Defense Kit

This kit provides defensive measures for the Radware Cloud WAF management API exposure vulnerability, where an unsecured internal management API was exposed to the public internet without authentication. This allowed attackers to access customer account details and cloud access keys.

## What's Exposed
- Customer cloud access keys that may have been compromised
- Internal management APIs potentially exposed to the public internet
- Customer account information (though no direct data compromise was reported)

## Files in this Kit

### Detection Rules
- `detect_unauth_api_access.yml`: Sigma rule for detecting unauthorized API access attempts
- `detect_public_exposure.rules`: Suricata rule for identifying public exposure of internal services

### Hunt Queries
- `hunt.md`: Queries to search for unusual API access patterns and potential compromise indicators

### Exposure Check Scripts
- `check_exposure.sh`: Checks local configuration for exposed services and risky settings
- `mitigate.sh`: Hardening measures to prevent similar exposures (dry-run by default)

### Usage
1. Use detection rules in your SIEM/log management system
2. Run hunt queries against your logs to identify potential compromise indicators
3. Execute `check_exposure.sh` to verify local configuration
4. Run `mitigate.sh` with `--apply` flag to apply hardening measures