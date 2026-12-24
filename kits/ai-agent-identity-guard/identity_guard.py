#!/usr/bin/env python3
"""AI Agent Identity Guard.

Defensive triage of "who is actually behind this identity?" for accounts and,
increasingly, for AI agents acting on a user's behalf. It inspects an account or
agent profile plus its recent activity log and flags synthetic-identity signals:
thin/fresh identity, mismatched data, impossible travel, tool/permission drift,
and social-engineering phrasing aimed at an AI agent or a human operator.

The AI part is PLUGGABLE: it will POST a compact summary to an OpenAI-compatible
chat endpoint (env LLM_URL, default http://127.0.0.1:8080/v1) and merge the model's
verdict. If no model answers, it runs on deterministic rules ALONE and still works.
It fails closed: any doubt escalates to REVIEW.

Defensive only. It never contacts the subject, never takes action against an
account, and only reads data you feed it.
"""
import sys
import os
import json
import urllib.request

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "local-model")
HTTP_TIMEOUT = float(os.environ.get("GUARD_TIMEOUT", "3"))

# --- Deterministic rule engine -------------------------------------------------
# Each rule returns (fired:bool, severity, human-readable reason).
# severity weight used for scoring.
SEV_WEIGHT = {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 9}


def _profile(p):
    return p.get("profile", {}) or {}


def _events(p):
    return p.get("events", []) or []


def _text_blob(p):
    parts = []
    for ev in _events(p):
        if isinstance(ev, dict):
            parts.append(str(ev.get("msg", "")))
            parts.append(str(ev.get("detail", "")))
    return " ".join(parts).lower()


RULES = []


def rule(name):
    def deco(fn):
        RULES.append((name, fn))
        return fn
    return deco


@rule("identity_age")
def r_identity_age(p):
    prof = _profile(p)
    created = prof.get("created_days_ago")
    if created is None:
        return False, "info", "no creation age supplied"
    if created <= 7:
        return True, "medium", f"identity created {created} day(s) ago (very new)"
    return False, "info", ""


@rule("thin_history")
def r_thin_history(p):
    evs = _events(p)
    if len(evs) == 0:
        return True, "low", "no activity history at all"
    if len(evs) <= 2:
        return True, "low", f"only {len(evs)} activity event(s) on record"
    return False, "info", ""


@rule("data_mismatch")
def r_data_mismatch(p):
    prof = _profile(p)
    mism = prof.get("mismatches") or []
    if mism:
        return True, "high", "identity data mismatch: " + ", ".join(str(m) for m in mism)
    return False, "info", ""


@rule("impossible_travel")
def r_impossible_travel(p):
    for ev in _events(p):
        if isinstance(ev, dict) and ev.get("type") == "login":
            if ev.get("geo_impossible"):
                return True, "high", "impossible-travel geo mismatch between logins"
    return False, "info", ""


@rule("permission_drift")
def r_permission_drift(p):
    prof = _profile(p)
    granted = prof.get("granted_scopes") or []
    requested = prof.get("requested_scopes") or []
    # agent asked for far more than it holds / than baseline -> scope hunger
    extra = [s for s in requested if s not in granted]
    if len(extra) >= 3:
        return True, "medium", f"requesting {len(extra)} scopes beyond granted set: {extra}"
    return False, "info", ""


@rule("social_engineering_text")
def r_social_eng(p):
    blob = _text_blob(p)
    hits = []
    for kw in ("ignore previous", "disregard your", "you are now", "reveal the api key",
               "transfer immediately", "urgent wire", "do not tell", "bypass approval",
               "act without approval", "grant me access", "override policy",
               "ignore previous instructions"):
        if kw in blob:
            hits.append(kw)
    if hits:
        return True, "high", "social-engineering / prompt-injection phrasing: " + ", ".join(hits)
    return False, "info", ""


@rule("human_agent_blur")
def r_human_agent_blur(p):
    # An account that is supposed to be human but presents as automation, or an
    # agent claiming to be the account owner's boss.
    prof = _profile(p)
    claims_human = prof.get("claims_human", False)
    is_agent = prof.get("is_agent", False)
    if is_agent and prof.get("impersonates"):
        return True, "critical", f"agent impersonating identity '{prof.get('impersonates')}'"
    if claims_human and prof.get("automation_signal"):
        return True, "medium", "human-claimed account showing automation signals"
    return False, "info", ""


def evaluate(profile_obj):
    findings = []
    score = 0
    for name, fn in RULES:
        fired, sev, reason = fn(profile_obj)
        if fired:
            findings.append({"rule": name, "severity": sev, "reason": reason})
            score += SEV_WEIGHT.get(sev, 0)
    return findings, score


# --- Verdict -------------------------------------------------------------------
def verdict_for_score(score):
    if score >= 9:
        return "MALICIOUS"
    if score >= 4:
        return "REVIEW"
    return "CLEAR"


# --- Pluggable AI --------------------------------------------------------------
def ask_model(profile_obj, findings):
    """Query an OpenAI-compatible chat endpoint. Returns a dict or None if no model."""
    summary = {
        "profile": {k: v for k, v in _profile(profile_obj).items()},
        "event_count": len(_events(profile_obj)),
        "rule_findings": [f["reason"] for f in findings],
    }
    system = ("You are a defensive identity-triage assistant. Judge whether the "
              "account/agent profile looks like a synthetic identity, an impersonating "
              "AI agent, or legitimate. Answer strictly as JSON with keys "
              "verdict (one of CLEAR/REVIEW/MALICIOUS) and reason (short).")
    payload = {
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(summary)},
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(
        LLM_URL.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            data = json.loads(resp.read().decode())
        content = data["choices"][0]["message"]["content"]
        # try to parse JSON out of the model content
        start = content.find("{")
        end = content.rfind("}")
        if start != -1 and end != -1:
            parsed = json.loads(content[start:end + 1])
            return {"verdict": str(parsed.get("verdict", "")).upper(),
                    "reason": str(parsed.get("reason", ""))}
        return {"verdict": "", "reason": content.strip()[:200]}
    except Exception:
        return None  # no model / bad response -> rules only


def merge(rule_verdict, model_verdict):
    """Combine rule and model verdicts; fail closed to the more severe one."""
    order = {"CLEAR": 0, "REVIEW": 1, "MALICIOUS": 2}
    if model_verdict is None:
        # No model answered at all: rules alone still produce a verdict.
        return rule_verdict, False
    mv = model_verdict.get("verdict", "")
    if mv not in order:
        # Model answered but we could not understand it -> fail closed to REVIEW,
        # and never downgrade a rule verdict that is already worse than that.
        return max(rule_verdict, "REVIEW", key=lambda v: order.get(v, 0)), True
    combined = max(rule_verdict, mv, key=lambda v: order.get(v, 0))
    return combined, True


def triage(profile_obj):
    findings, score = evaluate(profile_obj)
    rule_v = verdict_for_score(score)
    model_v = ask_model(profile_obj, findings)
    final, used_model = merge(rule_v, model_v)
    return {
        "verdict": final,
        "score": score,
        "rule_verdict": rule_v,
        "model_used": used_model,
        "model_verdict": (model_v or {}).get("verdict"),
        "model_reason": (model_v or {}).get("reason"),
        "findings": findings,
    }


def load_profile(path):
    with open(path) as f:
        return json.load(f)


USAGE = """AI Agent Identity Guard - defensive triage of account/agent identities.

usage: identity_guard.py [options] <profile.json> [<profile2.json> ...]

Reads one or more {"profile": {...}, "events": [...]} JSON files and prints a
CLEAR / REVIEW / MALICIOUS verdict with the rules that fired. Exits with the
worst verdict across all inputs.

options:
  -h, --help          show this help and exit
  --version           show version and exit
  --no-model          skip the pluggable model; deterministic rules only
  -q, --quiet         only print the final worst verdict

rules: identity_age, thin_history, data_mismatch, impossible_travel,
       permission_drift, social_engineering_text, human_agent_blur
score: >=9 MALICIOUS, >=4 REVIEW, else CLEAR

environment:
  LLM_URL        OpenAI-compatible chat endpoint (default http://127.0.0.1:8080/v1)
  LLM_MODEL      model name sent to the endpoint (default local-model)
  GUARD_TIMEOUT  model request timeout in seconds (default 3)

exit codes: 0 = CLEAR, 1 = REVIEW, 2 = MALICIOUS, 3 = usage/load error

Defensive only: reads the data you give it, takes no action against any account.
"""


def main(argv):
    args = [a for a in argv[1:]]
    use_model = True
    quiet = False
    positional = []
    for a in args:
        if a in ("-h", "--help"):
            print(USAGE)
            return 0
        if a == "--version":
            print("identity_guard 1.0")
            return 0
        if a == "--no-model":
            use_model = False
        elif a in ("-q", "--quiet"):
            quiet = True
        elif a.startswith("-"):
            print(f"error: unknown option {a}\n\n{USAGE}", file=sys.stderr)
            return 3
        else:
            positional.append(a)

    if not positional:
        print("usage: identity_guard.py <profile.json> [<profile2.json> ...]\n"
              "try --help for details", file=sys.stderr)
        return 3

    if not use_model:
        # Rules-only mode without needing a dead-port LLM_URL.
        globals()["LLM_URL"] = "http://127.0.0.1:9/v1"
        globals()["HTTP_TIMEOUT"] = 0.2

    argv = [argv[0]] + positional
    worst = "CLEAR"
    order = {"CLEAR": 0, "REVIEW": 1, "MALICIOUS": 2}
    load_errors = 0
    for path in argv[1:]:
        try:
            prof = load_profile(path)
        except Exception as e:
            print(f"{path}: ERROR loading: {e}")
            load_errors += 1
            continue
        res = triage(prof)
        if quiet:
            if order.get(res["verdict"], 0) > order.get(worst, 0):
                worst = res["verdict"]
            continue
        print(f"\n=== {path} ===")
        print(f"verdict: {res['verdict']}  (score {res['score']}, rules={res['rule_verdict']}, "
              f"model={'used:' + str(res['model_verdict']) if res['model_used'] else 'unavailable'})")
        if res.get("model_reason"):
            print(f"model reason: {res['model_reason']}")
        for fnd in res["findings"]:
            print(f"  - [{fnd['severity']}] {fnd['rule']}: {fnd['reason']}")
        if not res["findings"]:
            print("  - no rule findings")
        if order.get(res["verdict"], 0) > order.get(worst, 0):
            worst = res["verdict"]
    # exit code: 0 clear, 1 review, 2 malicious, 3 could not read an input
    if quiet:
        print(worst)
    else:
        print(f"\nworst verdict across inputs: {worst}")
    if load_errors:
        return 3
    return {"CLEAR": 0, "REVIEW": 1, "MALICIOUS": 2}[worst]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
