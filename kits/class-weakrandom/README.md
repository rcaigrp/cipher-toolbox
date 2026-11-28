# Weak Random Number Generation Detection Kit

This kit provides tools and guidance for detecting weak random number generation vulnerabilities in codebases.

## Components

- `check_weak_random.py`: Python script to scan Python files for insecure random usage
- `check_weak_rng.sh`: Shell script to scan shell scripts for insecure random patterns  
- `detection.yml`: Sigma rule for detecting weak RNG behavior
- `weak_rng_usage.yar`: YARA rule for identifying weak RNG patterns in binaries
- `hunt_query.json`: Query for hunting weak RNG usage in logs

## Usage

### Python Check
```bash
python3 check_weak_random.py /path/to/code/directory
```

### Shell Check  
```bash
./check_weak_rng.sh
```

### Detection Rules
The Sigma and YARA rules can be used with security monitoring tools to detect weak RNG behavior in real-time.

## Related Work

This kit addresses the vulnerability class described in:
- CVE-2026-122093: Perl Strong::Random predictability
- Various other weak RNG CVEs in web applications, embedded systems, and financial software