# Model Supply-Chain Risk Scanner

Scans JSON manifests describing AI model artifacts for supply-chain risks: unsafe serialization, unsigned/unhashed artifacts, remote code execution, insecure dataset sources, untrusted provenance, backdoor/trigger hints.

## Threat
Malicious or tampered model artifacts (pickle-family serialization, remote-code execution, dataset poisoning, unsigned weights) masquerade as legitimate weights; a poisoned artifact silently changes behavior or implants backdoors.

## Usage
`python3 scan_model_artifact.py <file-or-dir> [--llm] [--format json]`
Exit 2 = critical/high findings, 1 = findings, 0 = clean. LLM review optional via LLM_URL.

## Non-AI controls
Verify signatures/hashes out-of-band, prefer safetensors, disable trust_remote_code, pin dataset provenance, sandbox model execution, human approval before loading untrusted artifacts.

## Tests
`python3 tests/test_scan.py`
