# ai-model-ingest-guard — model-artifact ingestion triage

**TOPIC: model ingestion pipeline probe defense**

## The threat (attack ON AI systems — model supply chain)

AI platforms ingest untrusted model files from public hubs all day: safetensors
tensors, `torch.save` zip/pickle containers, GGUF/ONNX blobs, `config.json`
manifests. The ingestion service that downloads and parses those files is itself
an attack surface, and attackers now probe it deliberately.

Confirmed real-world case on this beat (The Hacker News, 2026-12-24, from a
JFrog research disclosure): researchers found **40+ systematically named
Hugging Face repositories** carrying **malicious pickle payloads, crafted model
files, malformed SafeTensors objects, and SSRF/injection probes**, aimed at the
backend that downloads and processes hub-hosted **LoRA models**, with indicators
pointing at an inference provider as the intended target. The repositories were
staged as a *test suite against the ingestion pipeline*, not against end users.

Why the pipeline is the soft spot:

- **Deserialization = code execution.** Anything pickle-based (`torch.load`,
  `.bin`/`.pt`/`.pkl` containers) runs arbitrary Python when loaded. A single
  careless load in an ingestion worker is RCE.
- **Malformed containers crash or exploit parsers.** Oversize/invalid safetensors
  headers, truncated zips, bogus GGUF versions — ingestion services that parse
  these in-process take DoS or worse.
- **Metadata is a channel.** `__metadata__` fields, config URLs and
  auto-mapping keys (`auto_map`, `trust_remote_code`) carry SSRF probes
  (`http://169.254.169.254/...`) and repo-code-fetch directives that a
  downstream service may honour.
- **Scale.** One attacker uploads a handful of files; every platform instance
  that fetches them runs the probe. This is the model-supply-chain version of
  a worm-shaped distribution channel.

Related context on the same beat: Anthropic's November 2025 report
(*Disrupting the first reported AI-orchestrated cyber espionage campaign*,
anthropic.com/news/disrupting-AI-espionage) showed attackers using AI agents
to run the whole intrusion lifecycle — automated target selection and
exploit-chaining against internet-facing systems. PaperCut's 2026-12-24
advisory likewise describes "complex AI generated multi-step attacks" against
internet-facing servers. Probing a model hub's ingestion backend fits the same
automation-at-scale pattern.

### Who is exposed
- ML platform / inference providers that auto-download hub models (LoRA hubs,
  model marketplaces, internal model registries)
- Any service that calls `torch.load` / `pickle.load` / `safetensors` parsers
  on files from an untrusted source
- Teams fine-tuning and sharing LoRA adapters — adapter repos are small,
  easy to stage, and often trusted more than full models

## The countermeasure

`guard/inspect_artifact.py` — a **read-only, static triage scanner** for
untrusted model artifacts. It never executes, unpickles, or loads anything:
it parses container structure (safetensors headers, zip contents, GGUF magic,
JSON manifests) and applies rules, then optionally asks an LLM for an
independent verdict.

Rules (all defensive detections of *shapes*, not payloads):

| Rule | Severity | What it catches |
|---|---|---|
| `pickle-exec-in-container` | critical | pickle GLOBAL imports of exec-capable modules (`os`, `subprocess`, `posix`, `system`…), REDUCE/STACK_GLOBAL callables in `.bin/.pt/.pkl` |
| `pickle-container` | medium | any pickle-protocol container (data-only) — flag for provenance check |
| `safetensors-huge-header` / `-bad-header` | high | header length beyond 16 MiB limit / non-JSON header (parser DoS probes) |
| `metadata-internal-url` | high | `__metadata__` referencing 169.254/10.x/localhost/metadata endpoints (SSRF probe) |
| `config-exec-mapping` | high | `auto_map` / `custom_pipeline` keys that pull repo code at load |
| `config-trust-remote-code` | medium | `trust_remote_code: true` |
| `config-internal-url` | high | internal/metadata URLs inside config.json |
| `dunder-tensor-key` | medium | `__proto__`-style / dunder tensor keys (parser confusion) |
| `tensor-dtype/shape/offset-suspicious` | high | malformed tensor specs (crash probes) |
| `gguf-bad-version` / `gguf-internal-url` | high | bad GGUF version, embedded internal URLs |
| `bad-protobuf` / `bad-container` / `bad-magic` | high | format-vs-extension mismatch |

Exit codes: `2` critical/high, `1` findings, `0` clean — so it drops into CI
or an ingestion pre-check gate.

**AI part (pluggable):** with `--llm-url` (default `LLM_URL` env, else
`http://127.0.0.1:8080/v1`) it sends a *metadata-only* evidence brief — name,
size, sha256, rule findings — to an OpenAI-compatible `/chat/completions`
endpoint and merges the model's `malicious|suspicious|benign` verdict into the
report. **No file contents leave the machine.** If the endpoint is down,
`--no-llm`, or the reply is unparseable, the tool degrades cleanly to rules
alone (verified in tests and against a dead endpoint).

## Run it

```bash
# scan one artifact or a whole directory (rules only)
python3 guard/inspect_artifact.py samples/malicious/ --no-llm

# with an LLM reviewer at the default endpoint
LLM_URL=http://127.0.0.1:8080/v1 python3 guard/inspect_artifact.py model.bin

# machine-readable for CI
python3 guard/inspect_artifact.py samples/ --no-llm --json
```

Fixtures live in `samples/benign/` and `samples/malicious/` (generated by
`tests/make_fixtures.py`; all inert test data — malformed headers, fake
metadata URLs, opcode-shaped pickle bytes that are **not** runnable exploits).

## Tests

```bash
python3 tests/make_fixtures.py     # regenerate samples
python3 tests/test_scanner.py      # 19/19 pass, exit 0
```

The suite checks: every benign sample stays clean (no critical/high), every
malicious sample trips its expected rule at exit 2, directory walks aggregate,
and the LLM path degrades to rules when the endpoint is unreachable. The LLM
path was additionally verified end-to-end against a local mock
OpenAI-compatible server (`tests/mock_llm_server.py`): the brief arrived and
the verdict merged (`LLM review: ok -> {'verdict': 'malicious', ...}`).

## Non-AI controls that matter more than any scanner

1. **Never `pickle.load`/`torch.load` untrusted files.** Use safetensors only;
   reject pickle containers at the edge. If you must load torch files, use
   `torch.load(..., weights_only=True)` and treat it as a crash surface.
2. **Run ingestion in an isolated, ephemeral worker** — no cloud metadata
   endpoint access (IMDSv2 / blocked 169.254.169.254), no ambient credentials,
   egress allow-listed. A poisoned artifact then fails quietly instead of
   becoming RCE or an SSRF pivot.
3. **Parse in a sandbox with memory/time limits**; malformed-container DoS is
   real (see the malformed SafeTensors fixtures).
4. **Pin and verify provenance**: hash/pin models, prefer signed artifacts,
   review `auto_map`/`trust_remote_code` before enabling, treat hub metadata as
   untrusted input.
5. **Human approval** before auto-promoting a newly uploaded model into
   inference serving; rate-limit ingest per publisher.
6. **Log and alert on ingest-time parse errors** — the JFrog campaign's
   malformed files would show up as a burst of parser crashes, which is a
   detection signal in itself.

## Known limits

- The pickle sweep is a heuristic opcode/import-string scan, not a pickle
  interpreter; exotic obfuscation may slip past (that is what the LLM review
  and sandboxing are for).
- GGUF key/value structures are not fully parsed — only magic, version and a
  URL sweep over the first 64 KiB.
- It triages files; it does not replace provenance verification or sandboxing.