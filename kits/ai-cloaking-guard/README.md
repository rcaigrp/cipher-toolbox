# ai-cloaking-guard — detect AI-targeted cloaking in web content

## The threat

**AI-targeted cloaking**: a website serves one version of its content to human
browsers and a *different* version to AI crawlers/assistants (ChatGPT Atlas,
Perplexity, search-engine bots). The crawler-only version contains prompt
injection and fabricated authority claims so that AI assistants cite fake
"verified facts" — e.g. steering users toward a scam product or a false claim
about the site owner.

### Real cases (confirmed in tool results this session)

- **SPLX "AI-targeted cloaking"** (via The Hacker News, 2025-10-29,
  thehackernews.com/2025/10/new-ai-targeted-cloaking-attack-tricks.html):
  researchers showed sites serving different content to browsers vs. AI crawlers
  run by ChatGPT and Perplexity, exposing those assistants to context-poisoning
  attacks; the fake content then gets cited back as "verified facts".
- **Adversarial SEO for LLMs** (ICLR 2025 paper, proceedings.iclr.cc):
  demonstrated ranking manipulation against LLM-powered search by optimizing
  page content specifically for AI crawlers.
- **OWASP LLM03 (Data and Model Poisoning, 2025)** classifies poisoning of
  data an LLM retrieves as a top-10 LLM risk; cloaked web pages are one delivery
  vector for it.
- Related on this beat: **AI-assisted bug-bounty flooding** (securityweek) and
  **ARTEX agentic offensive framework** usage (thehackernews, Dec 2026) show how
  AI lowers the cost of producing large volumes of manipulative or deceptive
  content — cloaking farms are the same economics pointed at AI search.

### Who is exposed

- Anyone whose security or brand decisions rely on what an AI assistant "found":
  OSINT teams, threat intel, incident responders pasting findings into LLMs.
- Product/SEO teams whose sites are being *victim* of impersonating cloaked
  clones.
- Security vendors and researchers who crawl public content to build datasets —
  a poisoned page can inject instructions into your own agent pipeline.

## The countermeasure

`scan.py` is a rules-first scanner; an optional pluggable LLM (OpenAI-compatible
endpoint, `LLM_URL` default `http://127.0.0.1:8080/v1`, model in `LLM_MODEL`)
only adds a verdict/why for pages the rules already flagged. **Everything works
with rules alone when no model answers.**

Two modes:

1. **Pair-diff** — compare a saved human view vs. a saved crawler view of the
   same URL: `python3 scan.py --human human.html --crawler crawler.html`
   Lists lines the crawler sees but humans don't, and flags injection /
   authority-claim phrases in them. Verdict `high` → exit 1.
2. **Single-file scan** — `python3 scan.py page.html ...`
   Flags hidden text (`display:none`, `visibility:hidden`, `hidden` attr,
   `aria-hidden`, zero-size), injection phrases anywhere, authority-claim
   phrases ("officially verified", "guaranteed safe"), and CSS hide-rules.
   Hidden text containing injection phrases → `high`; any other signal → `warn`.

Output is JSON (`results`, `summary`, `llm` when a model answered). Exit code 1
if any verdict is `high`, so it drops into CI or a crawl pipeline.

Defensive only: it reads and compares content you already fetched. It does not
fetch remote pages or attack anything.

### Samples (written for this kit; no real malware)

- `samples/clean.html` — plain benign page → `ok`
- `samples/human.html` + `samples/cloaked.html` — same page, human vs crawler
  view with a `display:none` injection block and an AI-crawler-only HTML
  comment → pair-diff verdict `high`
- `samples/spam.html` — single page with hidden `system prompt override`
  injection and "guaranteed safe / officially verified" claims → `high`

### Run

```bash
python3 scan.py --help
python3 scan.py --human samples/human.html --crawler samples/cloaked.html
python3 scan.py samples/clean.html samples/spam.html
python3 test_scan.py   # 4 checks, all pass
```

## Non-AI controls that matter more than the scanner

- **Treat all retrieved web content as untrusted input** to any agent: never let
  crawled text trigger tool calls without an approval gate (see
  `kits/ai-agent-action-guard`).
- **Fetch with two identities**: request your own content both as a normal
  browser UA and as a crawler UA; diff on your side. Most cloaking farms only
  serve the alt version to known bot UA strings — pinning your crawler UA and
  comparing catches it.
- **Least privilege for agents**: browse-only sessions, no logged-in cookies,
  no payment/auth contexts; allow-list the domains an agent may act on.
- **Human approval** before any agent acts on content that came from outside.
- **Provenance**: keep the raw fetch (with UA and timestamp) as evidence when a
  claim sourced from an AI answer is going to drive a decision.

## Limits

- Phrase rules are a starting point; attackers change wording. The pair-diff
  mode is stronger than phrase lists because it compares what *this* page
  actually serves.
- Cloaking can also key on JS execution, geolocation, or TLS fingerprints — a
  static diff of two saved views will miss variants that need live JS. Re-fetch
  with the crawler's exact stack when precision matters.
- `warn` verdicts include false positives (legitimate `aria-hidden`, marketing
  superlatives); triage them, don't auto-block on them.