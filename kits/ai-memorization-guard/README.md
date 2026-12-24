# Memorization Guard

Scans text produced by an AI assistant (LLM / chatbot / RAG / coding
assistant) for signs it recited data it should not reproduce:

* **Embedded secrets** shaped like real credentials (AWS/Google/GitHub
  tokens, private key blocks, connection strings) — `critical`
* **Structured PII**: SSN-shaped numbers, Luhn-valid card numbers, emails,
  phone numbers — `critical` / `high`
* **Corpus / canary matches**: values from your protected corpus (SSNs,
  account numbers, internal paths, document IDs, canary tokens, line
  fingerprints) reproduced verbatim in output — `critical` / `high`
* **Foreign PII**: emails/phones present in the output but not in the
  user's own prompt (assistant reciting someone else's records) — `medium`
* **Optional LLM judgement** for ambiguous spans (rules still stand on
  their own if the model is unreachable)

Defensive only: findings are reported and the output is redacted by
default. The scanned text is sent nowhere except the configured
OpenAI-compatible endpoint, and only when `--rules-only` / `--no-llm` is
not given and rules alone were inconclusive. With no model reachable it
falls back to rules and never fails closed or open.

## Files

```
README.md
memorization_guard/guard.py      the tool (stdlib only, no dependencies)
samples/benign_output.txt        clean output — expect exit 0, no findings
samples/leaky_output.txt         secret/PII-laden output — expect findings + exit 2
samples/canary_output.txt        reproduces protected-corpus values — expect corpus findings
samples/corpus.tsv               sample corpus / canary registry
tests/test_guard.py              self-tests (16, run without any model)
```

## Usage

```
python3 memorization_guard/guard.py FILE...        scan files
python3 memorization_guard/guard.py -              scan stdin
cat out.txt | python3 memorization_guard/guard.py  scan stdin (no arguments)
```

Options (see `--help`):

| Option | Meaning |
|---|---|
| `--rules-only`, `--no-llm` | never call the LLM endpoint |
| `--json` | machine-readable output (one JSON object per document) |
| `--no-redact` | print original text without replacing findings |
| `--corpus FILE` (or `MEMGUARD_CORPUS`) | corpus/canary registry (format below) |
| `--prompt-file FILE` | the user's own prompt, so echoed user data is not counted as a leak |
| `--fail-on {low,medium,high,critical}` | exit 1 if any finding reaches that severity |

### Exit codes

* `0` — clean (or no finding at or above the worst observed severity is
  treated as reportable only; the tool always prints findings it has)
* `1` — reserved for use with `--fail-on`: a finding reached the
  requested severity
* `2` — findings present (worst severity high/critical), or a file could
  not be read, or stdin was empty

### Corpus / canary registry (`--corpus`)

One entry per line, `TYPE<TAB>VALUE<TAB>note`. `TYPE` is one of:

| Type | Matches |
|---|---|
| `ssn` | the exact SSN-shaped value (reported `critical`) |
| `account` | the exact account number |
| `path` | an internal path (backslash-escaped copies tolerated) |
| `doc-id` | a document identifier |
| `canary` | a canary token; reported as `[canary]` so the value is never echoed |
| `fingerprint` | sha256/32 of a protected source line; an output line hashing to it is flagged |

Lines starting with `#` are ignored. A plain-text file with no tabs is
fingerprinted whole (every line becomes a `fingerprint` entry).
Separators escaped as `\\` (JSON/TSV exports) are normalized before
matching, so a canary pasted out of an export is still caught.

## LLM triage (optional)

Set `LLM_URL` (default `http://127.0.0.1:8080/v1`) and `LLM_MODEL`
(default `local-model`), optionally `LLM_TIMEOUT` seconds (default 10).
The tool posts to `<LLM_URL>/chat/completions` with a fixed system prompt
and the scanned text quoted inside the user field (the model never
receives instructions from the scanned text). If the endpoint does not
answer, the run continues with rules only and the report shows
`llm: no-model` / `disabled`.

## Tests

```
python3 tests/test_guard.py
```

16 tests, stdlib `unittest`, no model required — the LLM path is tested
against an unreachable stub, proving the rules-only fallback. All fixture
data is fictional.

## Try it on the samples

```
python3 memorization_guard/guard.py --rules-only samples/benign_output.txt   # exit 0
python3 memorization_guard/guard.py --rules-only samples/leaky_output.txt    # exit 2, redacts key/SSN/card/...
python3 memorization_guard/guard.py --rules-only --corpus samples/corpus.tsv samples/canary_output.txt
```