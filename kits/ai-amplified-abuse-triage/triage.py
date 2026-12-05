#!/usr/bin/env python3
"""AI-driven automated abuse triage.

Reads JSONL or CSV of events (one per line) and flags suspicious-looking
automated patterns: uniform payload size, high-frequency identical requests,
burst from many sources, repeated identical lures, impossible velocity.
Optional LLM call for final verdict. Works with rules alone.
"""
import argparse, csv, json, os, re, sys
from collections import Counter
from urllib import request

def load_events(path):
    events = []
    with open(path, newline='', encoding='utf-8') as f:
        if path.endswith('.csv'):
            for row in csv.DictReader(f):
                events.append(row)
        else:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try: events.append(json.loads(line))
                except Exception: continue
    return events

def rule_score(events):
    # global stats
    n = len(events)
    if n == 0: return 0, [], {}
    sigs = []
    score = 0
    # repeated identical payloads
    payloads = Counter(str(e.get('payload', '')) for e in events)
    _, top_payload_count = payloads.most_common(1)[0]
    if top_payload_count >= max(3, n * 0.3):
        score += 3; sigs.append(f'repeated identical payload ({top_payload_count}/{n})')
    # uniform size
    sizes = [len(str(e.get('payload', ''))) for e in events]
    if sizes and (max(sizes)-min(sizes)) <= 5 and n >= 3:
        score += 2; sigs.append('uniform payload size')
    # many sources
    sources = set(str(e.get('source_ip', '')) for e in events)
    if len(sources) >= 10 and n >= 20:
        score += 2; sigs.append(f'many sources ({len(sources)})')
    # burst rate: seconds between oldest and newest
    try:
        ts = [float(e.get('timestamp', 0)) for e in events]
        span = max(ts) - min(ts)
        if span > 0 and n / span >= 5:
            score += 2; sigs.append(f'velocity {n/span:.1f}/s')
    except Exception:
        pass
    # suspicious-looking content
    blob = ' '.join(str(e.get('payload', '')) for e in events).lower()
    for pat, name, pts in [
        (r'(click here|act now|verify your|urgent)', 'urgency/CTA', 1),
        (r'(password|credential|bank|account)', 'credential lure', 1),
        (r'(prize|won|lottery|congratulations)', 'reward lure', 1),
    ]:
        if re.search(pat, blob):
            score += pts; sigs.append(f'content: {name}')
    details = {'n_events': n, 'unique_sources': len(sources), 'top_payload_count': top_payload_count}
    return min(score, 10), sigs, details

def llm_verdict(events, rules_score, sigs):
    url = os.environ.get('LLM_URL', 'http://127.0.0.1:8080/v1')
    prompt = ('You are a security analyst. Is this batch of events AI-driven automated abuse? '
              'Reply with ALLOW-benign or FLAG-suspicious and one line reason.\n'
              f'events={len(events)} rules_score={rules_score} signals={sigs}\n'
              f'samples={json.dumps(events[:5])[:1500]}')
    try:
        body = json.dumps({'model': 'local', 'messages': [{'role':'user','content':prompt}], 'max_tokens': 200}).encode()
        req = request.Request(url.rstrip('/') + '/chat/completions', data=body,
                              headers={'Content-Type':'application/json'}, method='POST')
        with request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read())
            return data['choices'][0]['message']['content'].strip()
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('input')
    args = ap.parse_args()
    events = load_events(args.input)
    score, sigs, details = rule_score(events)
    llm = llm_verdict(events, score, sigs)
    verdict = 'FLAG' if score >= 4 else 'REVIEW' if score >= 2 else 'ALLOW'
    out = {'verdict': verdict, 'rule_score': score, 'signals': sigs, 'details': details,
           'llm_note': llm}
    print(json.dumps(out, indent=2))
    sys.exit(1 if verdict == 'FLAG' else 0)

if __name__ == '__main__':
    main()
