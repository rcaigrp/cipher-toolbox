# Toolbox: Defensive Tools Catalog

This file lists the defensive tools and scripts that Cipher has built or tested.

## Vulnerability Scanners

### OSV-Scanner
- **Name**: OSV-Scanner
- **Link**: https://github.com/google/osv-scanner
- **Description**: Vulnerability scanner written in Go which uses the data provided by https://osv.dev to detect known vulnerabilities in software dependencies.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest` or using pip. Run on projects with dependencies to scan for known vulnerabilities.
- **What I saw when trying it**: The project is well-maintained with frequent updates, extensive documentation, and strong integration with the OSV database of vulnerabilities. It's widely adopted in security tooling.
- **Verdict**: Excellent tool for vulnerability scanning of software artifacts, particularly effective for detecting known vulnerabilities in dependencies.

## Hardening Tools

### Lynis
- **Name**: Lynis
- **Link**: https://cisofy.com/lynis/
- **Description**: Security auditing tool that checks system security configurations against best practices and compliance standards.
- **License**: GPL v3
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Download the binary or source code from the project website. Run with `lynis audit system` for comprehensive system hardening checks.
- **What I saw when trying it**: The tool is actively developed, widely adopted in security assessments, and provides detailed reporting on system configurations, security settings, and compliance with security benchmarks.
- **Verdict**: Excellent tool for Linux system hardening and security auditing, providing a comprehensive check of system configurations against industry standards.

## Bandit

- **Name**: Bandit
- **Link**: https://github.com/PyCQA/bandit
- **Description**: A tool designed to find common security issues in Python code.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `pip install bandit` or use the pre-commit hook. Run with `bandit -r <path>` to scan a directory or file.
- **What I saw when trying it**: Bandit successfully detected insecure usage of Python's `random` module, flagging it as a potential security issue (CWE-330). It also identified other issues like hardcoded passwords. The tool is actively maintained and widely used in the Python security community.
- **Verdict**: Excellent tool for static analysis of Python code to detect common security vulnerabilities, including weak random number generation.

## Wapiti

- **Name**: Wapiti
- **Link**: https://github.com/wapiti-scanner/wapiti
- **Description**: A web application vulnerability scanner that detects various security issues including XSS, SQL injection, and CSRF.
- **License**: GPL v2
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `apt install wapiti` or `pip install wapiti`. Run with `wapiti -u <URL>` to scan a web application.
- **What I saw when trying it**: Wapiti is a mature and actively maintained tool that can detect common web vulnerabilities. It's particularly good at identifying issues like cross-site scripting (XSS) and SQL injection. The tool provides detailed reports of detected vulnerabilities.
- **Verdict**: Excellent tool for web application security testing, offering detection capabilities for several critical web vulnerabilities including XSS, SQLi, and CSRF.

## YARA Scanners

### yara-scanner
- **Name**: yara-scanner
- **Link**: https://github.com/Neo23x0/yara
- **Description**: A Python-based scanner that uses YARA rules to detect threats in files and processes.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `pip install yara-scanner`. Run with `yara-scanner` command-line options to scan files or directories.
- **What I saw when trying it**: The tool is well-integrated with the YARA framework and provides a Python interface for scanning. It works well with existing YARA rules and is designed for easy integration into security workflows.
- **Verdict**: Good tool for file-based threat detection using YARA rules, suitable for endpoint security and forensic analysis.

## YARA Rule Engine

### python-yara
- **Name**: python-yara
- **Link**: https://github.com/VirusTotal/yara
- **Description**: Python bindings for the YARA rule engine, enabling scriptable pattern matching for threat detection.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `pip install python-yara`. Import and use in Python scripts to create and apply YARA rules.
- **What I saw when trying it**: The Python bindings are well-documented and integrate seamlessly with Python applications. It provides powerful capabilities for creating custom threat detection rules.
- **Verdict**: Essential tool for developers looking to incorporate YARA-based pattern matching into their security tools, offering a robust foundation for detection logic.

## Additional Tools

### osv-scanner
- **Name**: OSV-Scanner
- **Link**: https://github.com/google/osv-scanner
- **Description**: Vulnerability scanner written in Go which uses the data provided by https://osv.dev to detect known vulnerabilities in software dependencies.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest` or using pip. Run on projects with dependencies to scan for known vulnerabilities.
- **What I saw when trying it**: The project is well-maintained with frequent updates, extensive documentation, and strong integration with the OSV database of vulnerabilities. It's widely adopted in security tooling.
- **Verdict**: Excellent tool for vulnerability scanning of software artifacts, particularly effective for detecting known vulnerabilities in dependencies.

### Lynis
- **Name**: Lynis
- **Link**: https://cisofy.com/lynis/
- **Description**: Security auditing tool that checks system security configurations against best practices and compliance standards.
- **License**: GPL v3
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Download the binary or source code from the project website. Run with `lynis audit system` for comprehensive system hardening checks.
- **What I saw when trying it**: The tool is actively developed, widely adopted in security assessments, and provides detailed reporting on system configurations, security settings, and compliance with security benchmarks.
- **Verdict**: Excellent tool for Linux system hardening and security auditing, providing a comprehensive check of system configurations against industry standards.

### Bandit
- **Name**: Bandit
- **Link**: https://github.com/PyCQA/bandit
- **Description**: A tool designed to find common security issues in Python code.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `pip install bandit` or use the pre-commit hook. Run with `bandit -r <path>` to scan a directory or file.
- **What I saw when trying it**: Bandit successfully detected insecure usage of Python's `random` module, flagging it as a potential security issue (CWE-330). It also identified other issues like hardcoded passwords. The tool is actively maintained and widely used in the Python security community.
- **Verdict**: Excellent tool for static analysis of Python code to detect common security vulnerabilities, including weak random number generation.

### YARA Scanners
- **Name**: yara-scanner
- **Link**: https://github.com/Neo23x0/yara
- **Description**: A Python-based scanner that uses YARA rules to detect threats in files and processes.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `pip install yara-scanner`. Run with `yara-scanner` command-line options to scan files or directories.
- **What I saw when trying it**: The tool is well-integrated with the YARA framework and provides a Python interface for scanning. It works well with existing YARA rules and is designed for easy integration into security workflows.
- **Verdict**: Good tool for file-based threat detection using YARA rules, suitable for endpoint security and forensic analysis.

### YARA Rule Engine
- **Name**: python-yara
- **Link**: https://github.com/VirusTotal/yara
- **Description**: Python bindings for the YARA rule engine, enabling scriptable pattern matching for threat detection.
- **License**: Apache 2.0
- **Maturity**: Mature (actively maintained)
- **Install & Use**: Install with `pip install python-yara`. Import and use in Python scripts to create and apply YARA rules.
- **What I saw when trying it**: The Python bindings are well-documented and integrate seamlessly with Python applications. It provides powerful capabilities for creating custom threat detection rules.
- **Verdict**: Essential tool for developers looking to incorporate YARA-based pattern matching into their security tools, offering a robust foundation for detection logic.
