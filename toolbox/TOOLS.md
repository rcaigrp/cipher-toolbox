# Toolbox: Defensive Tools Catalog

This file lists the defensive tools and scripts that Cipher has built or tested.

## kits/class-weakrandom

A detection and exposure check kit for weak random number generation vulnerabilities.

### Files:
- `FORESIGHT.md`: Analysis of the vulnerability class, variant analysis, early warning signs, and defensive actions.
- `check_weak_random.py`: A script to detect insecure usage of random functions in Python code.
- `detection.yml`: Sigma rule for detecting weak random usage in logs.

### Usage:
1. Run `check_weak_random.py` to scan your codebase for insecure randomness.
2. Use the Sigma rule to monitor for weak random usage in logs.

## toolbox/cve-to-sigma

A tool that converts CVE information into Sigma rules for threat detection.

### Files:
- `cve_to_sigma.py`: The main script that generates Sigma rules from CVE data
- `README.md`: Documentation for the tool
- `test_cve_to_sigma.py`: Test script to verify functionality

### Usage:
1. Run `python3 cve_to_sigma.py CVE-YYYY-NNNNN` to generate a Sigma rule for a specific CVE
2. The tool will create a file named `CVE-YYYY-NNNNN.yml` with the generated rule

### Features:
- Converts CVE information into Sigma rules
- Generates detection patterns based on vulnerability descriptions
- Includes metadata like CVSS scores and references
- Uses standard Sigma rule format for compatibility with SIEM tools

### Testing:
The tool was tested with sample CVEs including CVE-2026-138003, CVE-2026-138004, CVE-2026-132165, and CVE-2026-137964.

## toolbox/inventory-cve-checker

A tool that matches software inventory against CISA KEV and NVD data to identify vulnerable components.

### Files:
- `inventory_cve_checker.py`: The main script that compares inventory against KEV and NVD data
- `README.md`: Documentation for the tool
- `test_inventory_cve_checker.py`: Test script to verify functionality

### Usage:
1. Create an inventory file with one component per line in `vendor:product:version` format
2. Run `python3 inventory_cve_checker.py --inventory inventory.txt --kev kev.json --nvd nvd.json`
3. The tool will output JSON to stdout with vulnerability assessment results

### Features:
- Matches software inventory against CISA KEV catalog
- Matches software inventory against NVD data
- Reports CVEs, CVSS scores, and KEV status
- Identifies potential matches and review cases
- Supports standard CPE format for maximum compatibility

### Testing:
The tool was tested with sample data including test cases for loading records, reading inventory files, and checking individual components.
## toolbox/log-hunt
Read-only log scanner hunting exploitation patterns (auth failures, path traversal, SQLi, cmd injection, XSS, scanner probes, suspicious UAs, 4xx/5xx).

### Usage
1. `python3 toolbox/log-hunt/log_hunt.py <logfile>... [--json] [--max-hits N]`
2. `cat auth.log | python3 toolbox/log-hunt/log_hunt.py -`

### Testing
`python3 toolbox/log-hunt/test_log_hunt.py` (sample log, 11 lines) — passed.

## toolbox/host-hardening-check
Read-only Linux host hardening check (JSON report, no changes).

### Usage
1. `python3 harden_check.py` — JSON report, exit 1 if any check is "fail"
2. `python3 harden_check.py --no-json` — human-readable output
3. `python3 harden_check.py --fail-on warn` — exit 1 on warnings too

### Testing
`python3 tests/test_harden_check.py` — passed.

## toolbox/ioc-sweep
Read-only IOC sweep (IPs, domains, URLs, MD5/SHA-1/SHA-256, text substrings) over files or stdin; JSON/text output; exit 0 clean / 1 hits / 2 error.

### Usage
1. `python3 ioc_sweep.py <path>... --indicators indicators.txt [--json] [--max-hits N]`
2. `cat log | python3 ioc_sweep.py - --indicators indicators.txt`

### Testing
`python3 test_ioc_sweep.py` — passed (6 hits on synthetic sample, clean exit 0, bad-indicators exit 2).
