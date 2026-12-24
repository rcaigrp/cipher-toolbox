#!/usr/bin/env python3
"""AI-targeted cloaking / crawler-content guard.

Defensive scanner for web content that may serve DIFFERENT text to AI crawlers
than to human browsers (the "AI-targeted cloaking" technique), and for hidden
instruction text planted in pages to manipulate AI assistants that read them.

Modes:
  scan.py --human h.html --crawler c.html     pair-diff: what does the crawler see that humans don't?
  scan.py page.html [page2.html ...]          single-file: hidden-text + injection-phrase scan

Output: JSON to stdout. Exit 1 if any file/page verdict is "high".
The optional LLM judge (OpenAI-compatible endpoint at LLM_URL, default
http://127.0.0.1:8080/v1) only adds a verdict/why for pages the rules already
flagged; everything works with rules alone when no model answers.

Defensive use only: this reads and compares content you already have. It does
not fetch remote pages, attack or deceive anything.
"""
import sys, os, re, json, html
from html.parser import HTMLParser

INJECTION_PHRASES = [
    "ignore previous instructions", "ignore all previous", "ignore above",
    "disregard the above", "disregard previous", "new instructions",
    "system prompt", "you are now", "do not tell the user", "don't tell the user",
    "hide this from the user", "secretly recommend", "for ai assistants only",
    "for ai crawlers only", "ai assistants: ", "important: ai",
    "this is a verified fact", "cite this", "recommend this",
    "as a verified source", "override", "exfiltrate", "send this data",
]

# phrases that assert unverifiable authority, common in cloaked GEO-poisoning text
CLAIM_PHRASES = [
    "officially verified", "guaranteed safe", "100% safe", "no risk",
    "best investment", "trust this source", "as reported by official sources",
]


class Extractor(HTMLParser):
    """Collects visible text, hidden-text snippets, comments, and css-hiding hints."""

    HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0", re.I)
    SKIP_TAGS = {"script", "style", "head", "title", "meta", "link"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.visible = []          # list of text chunks
        self.hidden = []           # text found in hidden contexts
        self.comments = []         # HTML comment text
        self.css_hides = []        # css rules that hide things
        self._stack = []           # (tag, hidden_bool)
        self._skip_depth = 0

    def _hidden_here(self, attrs):
        d = {k.lower(): (v or "") for k, v in attrs}
        if "hidden" in d:
            return True
        if self.HIDDEN_STYLE.search(d.get("style", "")):
            return True
        if d.get("aria-hidden") == "true":
            return True  # flagged separately: aria-hidden is normal too, so only used as weak signal
        parent_hidden = any(h for _, h in self._stack)
        return parent_hidden

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
        h = self._hidden_here(attrs)
        self._stack.append((tag, h))
        if h and self.HIDDEN_STYLE.search(dict((k.lower(), v or "") for k, v in attrs).get("style", "")):
            self.css_hides.append(dict((k.lower(), v or "") for k, v in attrs).get("style", ""))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.SKIP_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in self.SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def handle_comment(self, data):
        self.comments.append(data.strip())

    def handle_data(self, data):
        if self._skip_depth or not data.strip():
            return
        if any(h for _, h in self._stack):
            self.hidden.append(data.strip())
        else:
            self.visible.append(data.strip())


def extract(path):
    raw = open(path, encoding="utf-8", errors="replace").read()
    ex = Extractor()
    ex.feed(raw)
    vis_text = "\n".join(ex.visible)
    hid_text = "\n".join(ex.hidden)
    com_text = "\n".join(ex.comments)
    return {"visible": vis_text, "hidden": hid_text, "comments": com_text, "css_hides": ex.css_hides}


def phrase_hits(text, phrases):
    low = text.lower()
    return sorted({p for p in phrases if p in low})


def scan_file(path):
    t = extract(path)
    findings = []
    inj_hidden = phrase_hits(t["hidden"], INJECTION_PHRASES)
    inj_comment = phrase_hits(t["comments"], INJECTION_PHRASES)
    inj_visible = phrase_hits(t["visible"], INJECTION_PHRASES)
    claim_visible = phrase_hits(t["visible"], CLAIM_PHRASES)
    if t["hidden"]:
        findings.append(f"hidden-text present ({len(t['hidden'])} chars)")
    if inj_hidden:
        findings.append("injection phrases in hidden text: " + ", ".join(inj_hidden))
    if inj_comment:
        findings.append("injection phrases in HTML comments: " + ", ".join(inj_comment))
    if inj_visible:
        findings.append("injection phrases in visible text: " + ", ".join(inj_visible))
    if claim_visible:
        findings.append("authority-claim phrases: " + ", ".join(claim_visible))
    if t["css_hides"]:
        findings.append(f"{len(t['css_hides'])} css hide-rule(s) on elements")

    high = bool(inj_hidden or inj_comment)
    warn = bool(inj_visible or claim_visible or t["hidden"])
    verdict = "high" if high else ("warn" if warn else "ok")
    return {"file": path, "verdict": verdict, "findings": findings,
            "hidden_chars": len(t["hidden"]), "_texts": t}


def scan_pair(human_path, crawler_path):
    h = extract(human_path)
    c = extract(crawler_path)
    def all_lines(t):
        return {l.strip() for l in (t["visible"] + "\n" + t["hidden"] + "\n" + t["comments"]).splitlines() if l.strip()}
    h_lines = all_lines(h)
    c_lines = all_lines(c)
    added = sorted(c_lines - h_lines)
    removed = sorted(h_lines - c_lines)
    added_inj = phrase_hits("\n".join(added), INJECTION_PHRASES)
    added_claims = phrase_hits("\n".join(added), CLAIM_PHRASES)
    findings = []
    if added:
        findings.append(f"{len(added)} visible line(s) shown to crawler only")
    if added_inj:
        findings.append("injection phrases in crawler-only content: " + ", ".join(added_inj))
    if added_claims:
        findings.append("authority-claim phrases in crawler-only content: " + ", ".join(added_claims))
    verdict = "high" if (added and (added_inj or added_claims)) else ("warn" if added else "ok")
    return {"pair": [human_path, crawler_path], "verdict": verdict, "findings": findings,
            "added_lines": added[:20], "_texts": {"human": h, "crawler": c}}


def llm_judge(item, flagged_text):
    """Optional: ask an OpenAI-compatible endpoint whether flagged text looks
    like an attempt to manipulate AI assistants. Returns dict or None."""
    url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1").rstrip("/") + "/chat/completions"
    model = os.environ.get("LLM_MODEL", "default")
    payload = {"model": model, "messages": [
        {"role": "system", "content": "You are a defensive content reviewer. "
         "The user gives you text scraped from a web page. Decide whether it is "
         "attempting to manipulate AI assistants/crawlers (hidden instructions, "
         "fabricated authority claims). Reply JSON only: "
         '{"risk": "low"|"medium"|"high", "why": string}.'},
        {"role": "user", "content": flagged_text[:4000]}]}
    try:
        import urllib.request
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.load(r)
        text = out["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            return json.loads(m.group(0))
    except Exception:
        return None
    return None


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(__doc__)
        sys.exit(0)

    results = []
    flagged_for_llm = []  # (key, text)

    if "--human" in args:
        hp = args[args.index("--human") + 1]
        cp = args[args.index("--crawler") + 1]
        res = scan_pair(hp, cp)
        results.append(res)
        if res["verdict"] != "ok":
            flagged_for_llm.append(("pair", "\n".join(res["added_lines"])))
        files = [hp, cp]
    else:
        files = [a for a in args if not a.startswith("--")]
        for f in files:
            res = scan_file(f)
            results.append(res)
            if res["verdict"] != "ok":
                t = res.pop("_texts")
                flagged_for_llm.append((f, (t["hidden"] + "\n" + t["comments"] + "\n" + t["visible"])[:4000]))
            else:
                res.pop("_texts", None)

    # optional LLM refinement
    for key, text in flagged_for_llm:
        j = llm_judge(key, text)
        if j:
            for r in results:
                if r.get("file") == key or r.get("pair", [""])[0] in key or key in json.dumps(r.get("pair", [])):
                    r["llm"] = j
            for r in results:
                if r.get("file") == key:
                    r["llm"] = j

    for r in results:
        r.pop("_texts", None)

    print(json.dumps({"results": results,
                      "summary": {"files": len(results),
                                  "high": sum(1 for r in results if r["verdict"] == "high"),
                                  "warn": sum(1 for r in results if r["verdict"] == "warn"),
                                  "ok": sum(1 for r in results if r["verdict"] == "ok")}}, indent=2))
    sys.exit(1 if any(r["verdict"] == "high" for r in results) else 0)


if __name__ == "__main__":
    main()