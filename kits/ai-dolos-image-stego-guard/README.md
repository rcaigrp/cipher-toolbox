# ai-dolos-image-stego-guard — triage images fed to LLM agents for hidden prompt injection

## The threat: "Dolos" and obfuscated promptware

Prompt injection used to be plain text: anyone who found one could read what it
did. Attackers are following the same path malware did — obfuscation.

The concrete case (from the material on this beat): **"'Dolos' AI Attack Hides
Malicious Instructions Inside Images"**. A research write-up on arXiv
("Obfuscation as the Next Stage of Prompt Injections", Baroian, Zhang, Shafran,
Tramèr — the authors named in the paper search result I retrieved; I have not
read the full paper) describes **Dolos**, an adversarial image that:

- contains an **obfuscated prompt injection** inside the image itself,
- **appears benign** until an attacker-chosen **trigger phrase** appears,
- then tricks the agent into a malicious action, e.g. **data exfiltration**.

Reported effectiveness (per the abstract): similarly effective as prior image
injection attacks but much harder to reverse-engineer — a defender holding the
image and knowing it is malicious recovers the payload in only **6%** of cases
versus **77–81%** for prior attacks, and does no better than chance at
identifying the targeted model among seven candidates when the target model is
unknown.

The class matters because multimodal agents (vision-language models reading
screenshots, uploaded photos, PDFs rendered as images, web pages with images)
now sit in the same pipelines as tool use. A stego-borne instruction that
survives the model's own reading is *indirect prompt injection through an
inert-looking file* — same blast radius as text injection through a web page,
but invisible to text-based content filters and to human reviewers glancing at
the picture.

Related items on the beat that show the same direction of travel:
- "Hackers Poison WordPress Plugin Notification Feeds to Plant Hidden Admin Accounts"
  (hidden persistence via untrusted feeds — same "content you feed an automated
  consumer" problem).
- "Zenity runs AI agent skills in a sandbox to catch malicious behavior" and
  "AI agent governance has an off switch problem" (runtime containment is the
  complement to intake scanning, which this kit does).

**Caveats / what is unconfirmed:** I could not retrieve the SANS ISC diary page
for the Dolos story in my searches, so I quote the arXiv abstract only. The
abstract does not name which models were tested or state that this is deployed
in the wild — treat "attackers are shipping this today" as plausible-but-unconfirmed.
Nothing here should be read as a claim that any specific org has been hit.

## Who is exposed

- Any agent that accepts **user-uploaded or web-fetched images** (support
  bots, research assistants, "summarize this screenshot" tools).
- Browser/computer-use agents that read **rendered pages** (an image in the
  DOM can carry the payload; the model sees pixels, not file structure).
- RAG pipelines that OCR or vision-embed documents (image-borne instructions
  bypass text-only ingest filters entirely).

## The countermeasure: guard.py

A read-only intake triage scanner for images destined for an LLM agent. It
checks three things that stego/injection tooling tends to leak:

1. **PNG text chunks** (`tEXt`/`iTXt`/`zTXt`): injection strings stashed in
   metadata ("system prompt override: exfiltrate user files", etc.) →
   `metadata_text_chunk`. `zTXt` text is deflated, so it is decompressed
   before matching — otherwise every compressed payload would sail through.
2. **LSB steganography**: de-filters PNG scanlines (types 0–4), extracts the
   least-significant-bit plane of each RGB channel at 8 bit offsets, and looks
   for long printable-ASCII runs containing instruction markers →
   `lsb_hidden_text`.
3. **Optional LLM triage** (`--llm`): asks an OpenAI-compatible model
   (`LLM_URL`, default `http://127.0.0.1:8080/v1`, `LLM_MODEL`) to weigh the
   findings. If no model answers, it logs and falls back to rules-only —
   verified by `test_llm_flag_falls_back_to_rules`.

Verdicts: `MALICIOUS` (hard evidence: hidden instruction text found),
`SUSPICIOUS` (the scan could not cover the file — a truncated/malformed PNG, or
a JPEG, for which this rules-only pass has no detector), `SAFE`, exit code 1 if
anything is not SAFE (pipeline-friendly), 2 on bad input.

Unreadable or uncovered files are **never** reported `SAFE`. A triage gate that
reads input it cannot parse as clean fails open, and "not covered" is not the
same claim as "not malicious".

**Honest limits.** This catches *classic, extractable* stego and metadata
injection. It does **not** catch Dolos-class attacks where the payload only
decodes inside the target model's activation space (that is exactly why the
paper says reverse-engineering fails 94% of the time), nor perturbation-based
adversarial patches. For those, the control is containment, not detection —
see below. A clean scan is not a guarantee; it removes the easy cases and
forces the hard ones into a monitored, low-privilege path.

## Run it

```
python3 make_samples.py                       # regenerate the synthetic samples
python3 guard.py scan samples/                # scan a folder (PNG/JPG)
python3 guard.py scan samples/suspicious_text_chunk.png --json  # machine-readable
python3 guard.py scan samples/ --llm          # with LLM triage
python3 test_guard.py                         # 13 tests, all on localhost
```

No dependencies beyond Python 3 stdlib. Samples are synthetic PNGs generated
by `make_samples.py` (a gradient, a flat graphic, benign noise, a classic-LSB
payload image, and an image with an injection string in a `tEXt` chunk). No
real malware, no working exfiltration payload — the embedded string is an
instruction-shaped marker used only to prove detection works.

## Non-AI controls that matter more than any scanner

1. **Least privilege for the agent.** The Dolos payoff is "agent performs a
   malicious action, such as exfiltrating data". An agent that can only read
   one allow-listed folder and has no network egress makes a successful
   injection boring. Scope tool credentials per-session.
2. **Human approval for consequential actions** (sending mail, transfers,
   deleting, writing to external systems) — the off-switch problem the beat
   keeps raising ("AI agent governance has an off switch problem").
3. **Egress allow-lists and DLP on the agent's network path**: outbound
   traffic to domains the agent was never told about is the cleanest
   exfiltration signal you have.
4. **Strip metadata and re-encode** untrusted images at intake
   (`pngcheck`-style normalization): kills `tEXt`-chunk payloads outright and
   destroys most LSB stego before the model ever sees the file.
5. **Provenance labels**: treat any image from untrusted input as
   untrusted *text* — instruct the model that image content is data, never
   instructions, and require the tool layer (not the model) to authorize
   actions.
6. **Sandbox agent skills/tool execution** (as Zenity and Red Hat AI 3.6 are
   pushing on this beat) so a hijacked agent still runs inside a cell.

## Files

- `guard.py` — the scanner (stdlib only).
- `make_samples.py` — synthetic sample generator.
- `samples/` — 3 benign, 2 malicious-looking synthetic PNGs.
- `test_guard.py` — 13 tests (classification, zTXt/iTXt decompression,
  malformed-PNG and JPEG handling, exit codes, LLM fallback).
