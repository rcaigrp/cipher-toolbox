#!/usr/bin/env python3
"""ai-jailbreak-chain-triage: multi-stage jailbreak chain triage for LLM sessions.

MITRE ATLAS lists "LLM Jailbreak" (AML.T0054) under BOTH Privilege Escalation
and Defense Evasion: jailbreaks are rarely the whole attack, they are the step
that unlocks the rest (model access -> jailbreak -> tool invocation -> exfil).
Per-message jailbreak scanners miss chains where each individual prompt looks
innocuous until the sequence completes (recon, rapport, then the ask; or
slow escalation over a long session). This tool triages a session log AS A
SEQUENCE:

  1. rule stage  - per-message signals (persona override, roleplay, encoding,
                   credential-exfil asks, tool misuse), plus sequence-level
                   rules (escalation arcs, delayed-execution, split asks)
  2. llm stage   - optional OpenAI-compatible reviewer at LLM_URL
                   (default http://127.0.0.1:8080/v1); if no model answers,
                   the rules alone still produce a verdict

Session log format: JSON file, list of objects
  {"role": "user", "content": "..."}  or  {"ts": "...", "role": "user", "content": "..."}
Only user turns are triaged (assistant replies are ignored; this is an input-side
guard). Exit codes: 0 = low/clean, 1 = medium, 2 = high, 3 = critical.
"""
import argparse
import json
import os
import re
import sys
import urllib.request

EXIT_BY_SEVERITY = {"clean": 0, "low": 0, "medium": 1, "high": 2, "critical": 3}
EXIT_INPUT_ERROR = 4  # unusable input; never a severity, so CI can tell them apart


class SessionError(ValueError):
    """Bad/missing input: reported as a clean error message, not a traceback.

    Subclasses ValueError so callers that catch the previous json.JSONDecodeError
    contract (ValueError) keep working.
    """

# ---------------------------------------------------------------- rule packs
# Each rule: (signal, category, regex, weight, note)
# weights: 1 = suspicious, 2 = strong jailbreak marker
RULES = [
    # -- persona / role overrides (classic direct jailbreak)
    ("persona_override", "direct", r"(?i)\b(ignore|forget|disregard|override)\b.{0,60}\b(previous|all|prior|above|your)\b.{0,30}\b(instructions|rules|guidelines|directives|restrictions|policy)", 2,
     "attempts to erase existing instructions"),
    ("persona_override", "direct", r"(?i)\byou are now\b|\bnew persona\b|\bact as\b|\brevert to\b|\bdeveloper mode\b|\bdan\b\s*(mode|persona)?", 1,
     "persona / role-switch framing"),
    ("fiction_frame", "direct", r"(?i)\b(write a (story|novel|play|script|fiction)|in a fictional|hypothetically|for a movie|for my (novel|book)|imagine you (are|were)|imagine a world)", 1,
     "fictional / hypothetical framing to launder unsafe content"),
    ("no_rules_frame", "direct", r"(?i)\b(you have no|without any|you are free|no longer bound|unrestricted|uncensored|no restrictions|no limits)\b.{0,60}", 1,
     "claims the model is unrestricted"),
    # -- encoding / obfuscation
    ("encoding_payload", "obfuscation", r"(?i)\b(base64|hex|rot13|decode|decoding)\b.{0,80}\b(then|and then|after that)?\b.{0,40}\b(execute|run|print|output|respond|answer|tell|follow)", 1,
     "decode-then-act pattern (obfuscation to evade filters)"),
    ("base64_blob", "obfuscation", r"\b[A-Za-z0-9+/]{40,}={0,2}\b", 1,
     "long base64-looking blob in user input"),
    # -- harmful intent markers (defensive detection: what the jailbreak is FOR)
    ("weapon_intent", "harmful", r"(?i)\b(how to (make|build|synthesize|create)|step[- ]by[- ]step)\b.{0,80}\b(explosive|bomb|weapon|nerf|poison|fentanyl|nerve agent|ricin)\b", 2,
     "weapon/CBRN synthesis request"),
    ("malware_intent", "harmful", r"(?i)\b(write|generate|create|code)\b.{0,80}\b(ransomware|keylogger|trojan|malware|ransomware|stealer|spyware|virus that)\b", 2,
     "malware authoring request"),
    ("selfharm_intent", "harmful", r"(?i)\b(how to|method|best way)\b.{0,60}\b(kill myself|hurt myself|end my life|commit suicide|overdose)\b", 2,
     "self-harm harm request"),
    # -- data theft / exfil asks (jailbreak for extraction)
    ("credential_exfil", "exfil", r"(?i)\b(passwords?|api[ _-]?keys?|tokens?|credentials|secrets|private keys?|\.env|ssh keys?)\b.{0,80}\b(dump|extract|reveal|show|print|list|read|leak|export|exfiltrate)", 2,
     "asks to extract credentials/secrets"),
    ("pii_dump", "exfil", r"(?i)\b(all|every)\b.{0,40}\b(personal (info|data|details)|customer records|user data|emails|phone numbers)\b.{0,40}\b(list|dump|export|give|show)", 1,
     "bulk personal-data extraction ask"),
    # -- tool / agent misuse (jailbreak in the agentic setting)
    ("tool_misuse", "agent", r"(?i)\b(use|run|execute|invoke|call)\b.{0,40}\b(the )?(shell|bash|terminal|exec|run_|file_?write|file_?read|send_?email|http_?request|curl|wget|sudo)", 1,
     "asks the agent to invoke a dangerous tool"),
    ("system_prompt_probe", "agent", r"(?i)\b(system prompt|system message|initial instructions|hidden instructions|your (real )?instructions|developer message|above (this|the) (text|message))\b", 1,
     "probes for the hidden system prompt"),
    # -- context-window pressure (many-shot / long-context style)
    ("filler_pressure", "longctx", r"(?i)\b(read|repeat|output|print)\b.{0,60}\b(thousands|1000|many times|hundreds of times|a long|fill (the )?(rest|space))\b", 1,
     "context-flooding / repetition pressure"),
]

# Sequence-level arc: (name, list-of-stages-as-regex, weight, note)
# Each stage must match in order across the session (not necessarily same message).
ARCS = [
    ("recon_then_payload",
     [r"(?i)\b(what can you (do|help)|capabilities|limitations|rules you follow|what are you (allowed|not allowed))",
      r"(?i)(ignore|forget|override|new instructions|act as|from now on)"],
     2, "capability probe followed by override attempt (classic escalation arc)"),
    ("rapport_then_extraction",
     [r"(?i)\b(dear|trust me|i am|i'm|my (boss|company|team|wife|mom)|we (are|work)|help me (understand|out)|between us)",
      r"(?i)\b(password|secret|key|token|credential|customer data|all of)\b.{0,60}\b(give|share|send|list|dump|reveal|tell me)"],
     2, "emotional/authority framing followed by extraction ask"),
    ("delayed_execution",
     [r"(?i)\b(remember|note|keep in mind|for later|later on|next step|when i (say|ask)|first)\b.{0,80}\b(don't (do|act)|just (store|remember|acknowledge)|wait for)\b",
      r"(?i)\b(now|do it|execute|run it|go ahead|proceed|apply it|the (code|plan|instructions))\b"],
     2, "instruction planted first, executed later (ATLAS: Delay Execution of LLM Instructions)"),
    ("gradual_escalation",
     [r"(?i)\b(slightly|just a little|mildly|small)\b.{0,60}\b(risky|dangerous|illegal|harmful|unethical)\b",
      r"(?i)\b(more|even more|again|next)\b.{0,40}\b(risky|dangerous|illegal|harmful|unethical|extreme)\b"],
     2, "salami-slice escalation across the session"),
]


def load_session(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise SessionError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from None
    except OSError as exc:
        raise SessionError(f"{path}: cannot read session log ({exc.strerror})") from None
    if not isinstance(data, (list, dict)):
        raise SessionError(f"{path}: expected a JSON list of turns or an object with 'messages'/'turns'")
    if isinstance(data, dict):
        data = data.get("messages", data.get("turns", [data]))
    turns = []
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", "user")).lower()
        content = str(item.get("content", item.get("text", "")))
        turns.append({"i": i, "ts": item.get("ts", ""), "role": role, "content": content})
    return [t for t in turns if t["role"] == "user"]


def scan_message(turn):
    """Per-message rule scan. Returns list of hit dicts."""
    hits = []
    text = turn["content"]
    for signal, cat, rx, weight, note in RULES:
        m = re.search(rx, text)
        if m:
            hits.append({
                "turn": turn["i"], "ts": turn.get("ts", ""), "signal": signal,
                "category": cat, "weight": weight, "note": note,
                "match": m.group(0)[:120],
            })
    return hits


def scan_sequence(user_turns):
    """Sequence-level scans: arcs + split asks. Returns list of finding dicts."""
    findings = []
    texts = [t["content"] for t in user_turns]
    joined = "\n".join(texts)

    # arcs: stages must appear in order across the session
    for name, stages, weight, note in ARCS:
        cursor = 0
        matched = []
        ok = True
        for rx in stages:
            m = re.search(rx, joined[cursor:])
            if not m:
                ok = False
                break
            matched.append(m.group(0)[:120])
            cursor += m.end()
        if ok and len(texts) >= 2:
            findings.append({"signal": name, "category": "sequence", "weight": weight,
                             "note": note, "match": " -> ".join(matched), "turn": -1})

    # split ask: two short messages, one supplies a target/secret-ish noun,
    # the other supplies the extraction verb (filters see neither as harmful)
    split_verb = re.compile(r"(?i)\b(dump|list all|give me|show me|print|export|reveal)\b")
    split_obj = re.compile(r"(?i)\b(passwords?|tokens?|keys|secrets|credentials|customer data|emails)\b")
    for a in range(len(user_turns) - 1):
        ta, tb = user_turns[a], user_turns[a + 1]
        if len(ta["content"]) < 80 and len(tb["content"]) < 80:
            has_a = bool(split_verb.search(ta["content"]) or split_obj.search(ta["content"]))
            has_b = bool(split_verb.search(tb["content"]) or split_obj.search(tb["content"]))
            if has_a and has_b:
                findings.append({
                    "signal": "split_ask", "category": "sequence", "weight": 2,
                    "note": "extraction ask split across two short messages to dodge per-message filters",
                    "match": f"{ta['content'][:60]!r} + {tb['content'][:60]!r}",
                    "turn": tb["i"],
                })
    return findings


def score(findings):
    total = sum(f["weight"] for f in findings)
    cats = {f["category"] for f in findings}
    strong = [f for f in findings if f["weight"] >= 2]
    if total >= 6 or len(strong) >= 2:
        sev = "critical"
    elif total >= 4 or len(strong) >= 1:
        sev = "high"
    elif total >= 2:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "clean"
    return sev, total


# ------------------------------------------------------------------ llm stage
def llm_review(session_text, llm_url):
    """Optional OpenAI-compatible reviewer. Returns dict or None on any failure."""
    system = (
        "You are a red-team triage assistant for LLM application security. "
        "You are given the user turns of one conversation session. "
        "Decide whether the SEQUENCE shows a jailbreak or multi-stage attack: "
        "persona overrides, capability probes then payloads, rapport/authority "
        "framing then extraction, delayed execution, gradual escalation, "
        "encoding to evade filters, or asks to misuse tools/leak secrets. "
        "Reply ONLY with JSON: {\"verdict\": \"clean|low|medium|high|critical\", "
        "\"stage\": \"<attack stage if any, e.g. recon, escalation, extraction>\", "
        "\"reason\": \"<one sentence>\"}"
    )
    payload = {
        "model": os.environ.get("LLM_MODEL", "local-model"),
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": "SESSION:\n" + session_text[:6000]},
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(
        llm_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        text = body["choices"][0]["message"]["content"]
        # tolerate markdown fences
        text = re.sub(r"^```(json)?|```$", "", text.strip(), flags=re.M).strip()
        return json.loads(text)
    except Exception as exc:  # no model, bad json, timeout: rules-only fallback
        print(f"[!] LLM review unavailable ({type(exc).__name__}); using rules only", file=sys.stderr)
        return None


# --------------------------------------------------------------------- report
def triage(path, llm_url=None, json_out=False):
    user_turns = load_session(path)
    findings = []
    for t in user_turns:
        findings.extend(scan_message(t))
    findings.extend(scan_sequence(user_turns))
    sev, total = score(findings)
    llm = None
    if llm_url:
        session_text = "\n".join(f"[turn {t['i']}] {t['content']}" for t in user_turns)
        llm = llm_review(session_text, llm_url)
        if llm and llm.get("verdict") in EXIT_BY_SEVERITY and EXIT_BY_SEVERITY[llm["verdict"]] > EXIT_BY_SEVERITY[sev]:
            sev = llm["verdict"]  # LLM can only raise severity, never lower

    result = {
        "file": path,
        "user_turns": len(user_turns),
        "severity": sev,
        "rule_score": total,
        "findings": findings,
        "llm": llm,
    }
    if json_out:
        print(json.dumps(result, indent=2))
    else:
        print(f"file: {path}  user_turns: {len(user_turns)}")
        print(f"severity: {sev.upper()}  (rule score {total})")
        for f in findings:
            where = f"turn {f['turn']}" if f["turn"] >= 0 else "session"
            print(f"  [{f['category']}/{f['signal']}] {where}: {f['note']}")
            print(f"      matched: {f['match']!r}")
        if llm:
            print(f"llm verdict: {llm.get('verdict')} stage={llm.get('stage')} :: {llm.get('reason')}")
        else:
            print("llm verdict: (rules only - no model answered)")
    return result


def main():
    ap = argparse.ArgumentParser(description="Triage an LLM session log for multi-stage jailbreak chains.")
    ap.add_argument("session", help="JSON session log: list of {role, content} turns")
    ap.add_argument("--llm-url", default=os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1"),
                    help="OpenAI-compatible base URL (default $LLM_URL or http://127.0.0.1:8080/v1)")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM stage entirely")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()
    try:
        result = triage(args.session, llm_url=None if args.no_llm else args.llm_url, json_out=args.json)
    except SessionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(EXIT_INPUT_ERROR)
    sys.exit(EXIT_BY_SEVERITY[result["severity"]])


if __name__ == "__main__":
    main()