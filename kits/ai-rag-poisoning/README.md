# AI RAG Poisoning / Knowledge-Base Integrity Triage

## Threat
RAG poisoning: an attacker (or compromised upstream source) injects fabricated or deceptive documents into a retrieval/knowledge base. The LLM then cites false facts as authoritative, manipulates decisions, exfiltrates context or impersonates legitimate internal notices.

Real examples: 2025 arXiv paper (arxiv.org/pdf/2507.05093) exposes RAG data-loader-stage poisoning; walkthroughs demonstrate fabricated documents injected into ChromaDB knowledge bases that the LLM reports as fact.

## Who is exposed
Any production RAG / enterprise chatbot / knowledge-assistant that ingests third-party docs, web pages, or user-submitted files without provenance checks.

## Countermeasure
`triage.py` performs read-only static analysis of a candidate document and flags:
- invisible/obfuscated unicode
- hidden HTML comments containing instruction/credential keywords
- instruction-override phrasing
- fabricated provenance ("official verified memo from the board")
- privileged-claim + credential/secret co-occurrence
- relevance-gaming language
- fabricated statistics
- suspicious URLs / authorship
- role impersonation
Optionally calls an OpenAI-compatible LLM (`LLM_URL`, default http://127.0.0.1:8080/v1, `LLM_MODEL`) for an independent risk read; works rule-only with `--no-llm`.

## Non-AI controls
- Provenance and signature checks on ingested docs; treat untrusted sources as quarantine-only.
- ACL-scoped retrieval; the LLM must never see chunks above the caller's ACL.
- Human review for high-impact claims; citation grounding + verifier step.
- Rate-limit + audit ingestion; monitor drift in top-retrieved sources.

## Run
```bash
python3 triage.py <file> [--no-llm] [--threshold N]
```
Exit 1 = flagged. Tests: `python3 tests/test_triage.py`.
