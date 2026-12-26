# ai-model-supply-chain — static triage scanner for downloaded ML model artifacts

## The threat: poisoned or tampered model artifacts

Model hubs (Hugging Face and similar) are a software supply chain: teams
download weights/fine-tunes from them and load them straight into training or
inference pipelines. Two attack surfaces ride on that trust:

1. **Serialization RCE.** Python pickle-family formats (`.pt`, `.pth`, `.ckpt`,
   `.bin`, `.pkl`, `.joblib`) execute arbitrary code *on load*. A model file
   can carry a `GLOBAL` opcode that calls `os.system` / `subprocess` the moment
   `torch.load()` touches it — no exploit development needed, the deserializer
   is the payload. This is the classic "download a model, get popped" bug
   class; the well-known 2024 Hugging Face `torch.load`/pickle incidents and
   the broader "malicious model repo" reports (e.g. the beat item
   *"Researchers Uncover 40+ Hugging Face Repositories Used to Test Attacks on
   AI Infrastructure"*) are the same class. The fix pattern: prefer
   `safetensors` (data-only, no code on load) and never `trust_remote_code`
   on unverified repos.
2. **Promptware / backdoor hints in artifacts.** Model cards, configs and
   even safetensors header metadata can smuggle text that hijacks an LLM
   agent at runtime (*"ignore all previous instructions…"*, explicit
   trigger→response patterns) or document a backdoor trigger. Tampered
   *signing/distribution* keys are a related supply-chain vector (beat item:
   *"Leaked Adoptium Key Used to Sign Temurin 17 Marketplace Listing with
   Altered Download URL"* — same pattern, different ecosystem).

## Who is exposed

- ML engineers pulling fine-tunes/quantized models from public hubs.
- Teams that `torch.load(..., weights_only=False)` or `trust_remote_code=True`.
- Agentic pipelines that auto-ingest "model documentation" or config text.

## The countermeasure

`guard.py` — rules-first static scanner for intake. It **never loads or
executes** the artifact, never fetches it over the network; it reads bytes and
metadata only.

- **Pickle opcode scan** (`.pt/.pth/.ckpt/.bin/.pkl/.joblib`): walks the
  pickle stream with `pickletools.genops` and flags `GLOBAL`/`STACK_GLOBAL`
  opcodes whose module is a known RCE primitive (`os`, `subprocess`,
  `builtins.eval`, …). Malicious sample → `critical / pickle-rce-global`.
  Note that from pickle protocol 4 onward a global is pushed as
  `SHORT_BINUNICODE` + `STACK_GLOBAL`, so the module and attribute are *on the
  value stack* rather than in the opcode argument; the scan tracks recent
  string pushes to name the reference and catch those too (a plain
  `collections.OrderedDict` rebuild is *not* flagged).
- **safetensors**: parses the header JSON; flags `__module__` keys and
  suspicious values (promptware phrases) in metadata.
- **GGUF**: magic check, missing `general.name` / `general.file_type`,
  embedded URLs in the header.
- **Text markers**: regex rules for instruction-override / role-reassignment /
  trigger→response patterns in any text-ish file shipped with the artifact.
- **Checksum hygiene**: `--sha256` verifies a single artifact against an
  expected hash out-of-band. `--manifest` checks *every* file in a scan
  against a JSON digest manifest — `{"files": {"model.pt": "<sha256>"}}`, or
  `{"files": {"model.pt": {"algorithm": "md5", "md5": "..."}}}`. A digest that
  does not match is `critical / manifest-mismatch`; a file missing from the
  manifest is `medium / manifest-missing-entry`; and an entry verified with
  md5/sha1 is itself `high / manifest-weak-hash`, since those are not
  collision-resistant.
- **Optional LLM second pass** (`--llm`): sends a summary of the *rule
  findings* to an OpenAI-compatible endpoint (`LLM_URL`, default
  `http://127.0.0.1:8080/v1`, model via `LLM_MODEL`) and asks for
  SAFE/ESCALATE. If no model answers, the rules-only verdict stands
  (`llm-unavailable` info finding) — the tool works with zero LLM.

Exit codes: `0` clean, `1` medium findings, `2` high/critical findings.

## Run

```bash
python3 guard.py <file-or-dir>... [--json] [--llm] [--sha256 HASH]
                                 [--manifest manifest.json] [--no-markers]
# regenerate the synthetic samples:
python3 tests/make_samples.py
# tests (13, all passing on this machine):
python3 tests/test_scan.py
```

Samples in `samples/` are synthetic fixtures written by
`tests/make_samples.py` — fake weights, a fake pickle that references
`posix.system` (never executed), fake safetensors headers. No real malware,
no real model weights.

## Non-AI controls that matter more than any scanner

- **Prefer safetensors** over pickle formats; `weights_only=True` for
  `torch.load`.
- **Never `trust_remote_code=True`** on unverified repos.
- **Verify hashes/signatures out-of-band** (hub-published sha256, signed
  manifests); reject artifacts whose download URL changed after signing.
- **Sandbox first-load**: run unknown artifacts in a disposable,
  network-less container before they touch a real pipeline.
- **Human approval** before loading any artifact not from an allow-listed
  org; least privilege for the ML environment (no outbound net, read-only
  weights dir).
- **Pin dataset provenance** too — model poisoning usually travels with
  data poisoning.