#!/usr/bin/env python3
"""AI-assisted vuln evidence triage. Rules-only fallback; optional OpenAI-compatible endpoint via LLM_URL."""
import argparse, json, os, re, sys
import urllib.request

EXPLOIT_SIGNALS = [
    (r'\bpublic(ly)? (?:proof|poc|exploit)', 'public exploit/PoC', 'high'),
    (r'\bin the wild', 'used in the wild', 'high'),
    (r'\bKEV\b|CISA Known Exploited', 'CISA KEV', 'high'),
    (r'unauthenticated', 'unauthenticated', 'medium'),
    (r'\brce\b|remote code execution|arbitrary code', 'RCE', 'high'),
    (r'\bsql injection', 'SQLi', 'medium'),
    (r'\bxss\b|cross-site scripting', 'XSS', 'low'),
    (r'\bssrf\b', 'SSRF', 'medium'),
    (r'(?<!un)patch(?:ed)?(?!.*unpatched)', 'patch available (check vendor)', 'info'),
    (r'unpatched|no patch|wont fix|won.t fix', 'no patch / unpatched', 'high'),
]

def rule_scan(text):
    t = text.lower()
    findings = []
    for pat, label, weight in EXPLOIT_SIGNALS:
        if re.search(pat, t):
            findings.append({'signal': label, 'weight': weight})
    score = 0
    for f in findings:
        score += {'high': 3, 'medium': 2, 'low': 1, 'info': 0}[f['weight']]
    sev = 'critical' if score >= 8 else 'high' if score >= 5 else 'medium' if score >= 3 else 'low'
    return {'severity_hint': sev, 'score': score, 'findings': findings, 'model': 'rules-only'}

def llm_scan(text):
    url = os.environ.get('LLM_URL', 'http://127.0.0.1:8080/v1')
    payload = {'model': os.environ.get('LLM_MODEL', 'local'),
               'messages': [{'role':'system','content':'You triage vulnerability reports. Return JSON only: severity, exploit_signals, caveats, what_to_check.'},
                            {'role':'user','content':text}],
               'max_tokens': 600}
    req = urllib.request.Request(url.rstrip('/') + '/chat/completions', data=json.dumps(payload).encode(),
                                 headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req, timeout=10) as r:
        resp = json.loads(r.read())
    content = resp['choices'][0]['message']['content']
    m = re.search(r'\{.*\}', content, re.S)
    return json.loads(m.group(0)) if m else {'raw': content}

def main():
    ap = argparse.ArgumentParser(description='Triage a vulnerability report (rules + optional LLM).')
    ap.add_argument('file')
    args = ap.parse_args()
    text = open(args.file).read()
    try:
        res = llm_scan(text)
        res['model'] = 'llm'
    except Exception:
        res = rule_scan(text)
    print(json.dumps(res, indent=2))

if __name__ == '__main__':
    main()
