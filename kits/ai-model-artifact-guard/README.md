# ai-model-artifact-guard — triage a downloaded ML model file before you load it

**TOPIC: malicious model artifact triage**

## The threat (attack ON AI systems — model supply chain)

A team downloads a model from a public hub (`model.pt`, `pytorch_model.bin`,
`model.safetensors`, `model.joblib`, `model.pkl`) and hands it to a training or
inference pipeline. Several of those formats are **pickle-family containers**:
when the pipeline calls `torch.load` / `pickle.load` / `joblib.load` on them,
Python can execute arbitrary code *during deserialization* — before any weights
are read, before any sandbox you configured sees a request. The compromise is
triggered by the *load*, not by any user action.

This is not theoretical:

- **Hugging Face, real reverse shells (JFrog, Feb 2024).** JFrog Security
  Research found a malicious ML model on Hugging Face that opened a reverse shell
  when loaded, and traced a broader pattern of model-based code execution on the
  platform.
  <https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/>
- **CSA "Poisoned Pipelines" (May 2026).** The Cloud Security Alliance AI Safety
  Initiative documents that open model/agent-skill registries are now viable
  malware-distribution channels, and that pickle's load-time code execution has
  been "repeatedly exploited in the wild on Hugging Face since at least March
  2024." It also reports that in **February 2026 Koi Security found 341 malicious
  skills in the ClawHub agent-skill registry**, one campaign shipping the
  **Atomic Stealer** infostealer to macOS users.
  <https://labs.cloudsecurityalliance.org/research/csa-research-note-malicious-ai-model-repositories-attack-sur/>
- **Scanners themselves are bypassable (verified via NVD).** `mmaitre314/picklescan`,
  a common pickle scanner, had three CRITICAL (CVSS 9.3) bypasses published
  2025-09-17: **CVE-2025-10155** (a standard pickle given a PyTorch-related
  extension skips checks), **CVE-2025-10156** (a ZIP with a bad CRC halts the
  scan), **CVE-2025-10157** (deep nesting of a safe payload hides a malicious
  one). Lesson: *no single scanner is the line of defense.*
  <https://nvd.nist.gov/vuln/detail/CVE-2025-10155>

OWASP classifies this as **LLM03:2025 Supply Chain** in the Gen AI Top 10
(<https://genai.owasp.org/llmrisk/llm032025-supply-chain/>).

## Who is exposed

- Data-science and MLOps teams that pull models from public hubs or community
  registries and load them with `torch.load`/`pickle`/`joblib`.
- Inference servers that auto-load whatever is in a model directory.
- Agent platforms that ingest community "skills"/tools (the ClawHub case).
- Anyone with `trust_remote_code=True` or a `custom` model head enabled.

## How the countermeasure works

`artifact_guard.py` triages a downloaded artifact **without executing,
unpickling, importing, or loading it**. It only parses the container
(raw / gzip / zip / safetensors header) and inspects bytes and structure. Two
layers:

1. **Deterministic triage (always works, no model).**
   - Identifies the container format (pickle protocol byte, ZIP `PK`, gzip
     `\x1f\x8b`, safetensors JSON header).
   - Scans the pickle stream for classic load-time-RCE symbols
     (`subprocess`, `os.system`, `nt`, `pty`, `socket`, `__reduce__`,
     `__setstate__`, `types.CodeType`, etc.).
   - Inside ZIP containers, lists members and flags **hidden executable/script
     payloads** stashed among the weights (`.py`, `.sh`, `.exe`, `.so`, …) — the
     "trojan bundle" trick.
   - Flags `trust_remote_code` / `auto_map` config markers.
   - Flags **path-traversal member names** in an archive (`../../etc/...`), the
     zip-slip trick where extraction lands a file outside the target directory.
   - Corrupt or truncated containers (a `PK` header that will not parse, a gzip
     cut off mid-stream) are reported as findings instead of aborting the scan.
   - Verdicts: `clean` / `suspicious` / `malicious` / `error`. Exit 2 =
     malicious, 1 = suspicious, 3 = a path could not be triaged, 0 = clean.
2. **Optional LLM-assisted review (pluggable).** With `--llm`, it POSTs a compact
   triage summary to an OpenAI-compatible endpoint at `LLM_URL`
   (default `http://127.0.0.1:8080/v1`) and prints the model's verdict. **If no
   model answers, it still returns the deterministic verdict and marks the LLM
   review "unavailable"** — the rules alone are the floor.

## How to run

```bash
# generate the synthetic test samples (never real malware)
python3 make_samples.py

# generate the corrupt/odd-container edge fixtures
python3 make_edge_samples.py

# rules-only triage of a directory
python3 artifact_guard.py samples/

# with LLM review (needs a local OpenAI-compatible endpoint)
LLM_URL=http://127.0.0.1:8080/v1 python3 artifact_guard.py --llm model.pt

# machine-readable output
python3 artifact_guard.py samples/ --format json
```

Run the test suite:

```bash
python3 tests/test_artifact_guard.py
```

Last run on this computer: **ALL TESTS PASSED** — 7/7 sample verdicts correct,
exit code 2 as expected, graceful LLM fallback when no model is listening,
4/4 corrupt-container edge cases reported without crashing, the zip-slip rule
fires, and an unreadable path returns `error` with exit 3 and no traceback.

## What this tool deliberately does NOT do

It does not block loading by itself — a bytes scanner can be bypassed (see the
picklescan CVEs above). It is a **pre-load triage + provenance signal**, one
layer of several. Treat a `clean` verdict as "no obvious markers," not "safe."

## Non-AI controls that matter more than any scanner

- **Prefer `safetensors`** (tensor-only, no code execution) over pickle-family
  containers; reject `.pt/.pkl/.joblib` from untrusted sources at the boundary.
- **Disable `trust_remote_code`** and custom heads unless you audited the code.
- **Load untrusted models in a sandbox**: no network egress, read-only FS, least
  privilege, no secrets in the environment.
- **Verify provenance out-of-band**: pin the repo revision, check the publisher,
  compare the file hash against the upstream release; don't trust a "safe" label.
- **Human approval** before a first-time model is loaded into a pipeline with
  credentials or network access.
- **Allow-list** which model sources/registries the pipeline may pull from.

## Files

- `artifact_guard.py` — the triage tool (rules + optional LLM).
- `make_samples.py` — generates synthetic benign/malicious fixtures.
- `make_edge_samples.py` — generates corrupt/odd-container fixtures
  (truncated zip and gzip, an empty archive, a zip-slip member name).
- `samples/` — the generated benign/malicious test files.
- `edge/` — the generated corrupt-container test files.
- `tests/test_artifact_guard.py` — regression test (samples, edge cases,
  LLM fallback, unreadable path).