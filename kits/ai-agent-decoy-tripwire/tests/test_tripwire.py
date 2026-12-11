#!/usr/bin/env python3
"""Tests for tripwire.py. Run with: python3 -m pytest tests/ -v (or plain python3)."""
import json
import subprocess
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import tripwire  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, '..', 'samples')


def load(name):
    with open(os.path.join(SAMPLES, name), encoding='utf-8') as fh:
        return [json.loads(l) for l in fh if l.strip()]


def test_benign_sample_low_score():
    for event in load('benign.jsonl'):
        v = tripwire.assess_event(event)
        assert v['verdict'] in ('IGNORE', 'MONITOR'), v
        assert v['score'] <= 50, v


def test_agent_drift_sample_escalates():
    escalates = 0
    for event in load('agent_drift.jsonl'):
        v = tripwire.assess_event(event)
        if v['verdict'] == 'ESCALATE':
            escalates += 1
    assert escalates >= 2, 'expected the decoy-sweeping agent events to escalate'


def test_model_verdict_offline(monkeypatch=None):
    # No server on the loopback port -> model layer must degrade gracefully to None.
    os.environ['LLM_URL'] = 'http://127.0.0.1:1/v1'
    assert tripwire.model_verdict({'type': 'canary_key_use'}) is None


def test_model_verdict_rejects_non_loopback(monkeypatch=None):
    os.environ['LLM_URL'] = 'http://evil.example.com/v1'
    # Must not even try to connect: returns None fast, no DNS/network use.
    assert tripwire.model_verdict({'type': 'canary_key_use'}) is None


def test_rules_fire_independently_of_model():
    event = load('agent_drift.jsonl')[0]
    score, fired = tripwire.rule_score(event)
    assert 'canary_hit' in fired  # any decoy/canary-type event is notable
    assert 'burst_of_distinct_decoys' in fired
    assert 'fast_sequence' in fired
    assert 'tool_like_user_agent' in fired
    assert score >= 60


def test_cli_exit_code(tmp_path=None):
    import subprocess
    script = os.path.join(HERE, '..', 'tripwire.py')
    r = subprocess.run([sys.executable, script, os.path.join(SAMPLES, 'agent_drift.jsonl'), '--json'],
                       capture_output=True, text=True,
                       env={**os.environ, 'LLM_URL': 'http://127.0.0.1:1/v1'})
    assert r.returncode == 1  # at least one ESCALATE
    lines = [json.loads(l) for l in r.stdout.splitlines()]
    assert len(lines) == 4
    assert any(l['verdict'] == 'ESCALATE' for l in lines)


def test_model_layer_used_when_endpoint_answers():
    import http.server
    import threading

    class ChatHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.dumps({'choices': [{'message': {'content': 'KIND=ai_agent EXPLANATION=looks like an agent loop'}}]}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', 0), ChatHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    os.environ['LLM_URL'] = f'http://127.0.0.1:{srv.server_port}/v1'
    try:
        # A modest event that rules alone would only MONITOR gains the model's ai_agent bump.
        event = {'type': 'canary_key_use', 'user_agent': 'curl/8.4.0', 'ui_interaction': 'none', 'hour': 14}
        score, fired = tripwire.rule_score(event)
        v = tripwire.assess_event(event)
        assert v['model_kind'] == 'ai_agent', v
        assert v['score'] == min(100, score + 20), v
        assert v['model_explanation'].startswith('looks like an agent loop'), v
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == '__main__':
    fns = [v for k, v in sorted(globals().items()) if k.startswith('test_')]
    for fn in fns:
        fn()
        print(f'{fn.__name__}: PASS')
    print(f'{len(fns)} tests passed')

def test_human_note_words_are_not_enumeration_evidence():
    # Regression: a human note saying "enumerated" used to fire enumeration_pattern
    # because the whole event blob was scanned instead of the telemetry fields.
    event = {
        'type': 'decoy_asset_hit', 'decoy_id': 'b1', 'src_ip': '10.0.0.9',
        'user_agent': 'Mozilla/5.0 browser', 'ui_interaction': 'active', 'hour': 12,
        'note': 'internal red-team console enumerated decoy buckets during approved exercise',
    }
    score, rules = tripwire.rule_score(event)
    assert 'enumeration_pattern' not in rules, (score, rules)
    assert score <= 20, (score, rules)


def test_enumeration_in_telemetry_fields_still_fires():
    event = {'type': 'honeypot_endpoint_hit', 'path': '/admin/../enumerate',
             'user_agent': 'scanner-agent/1.0'}
    score, rules = tripwire.rule_score(event)
    assert 'enumeration_pattern' in rules, (score, rules)


def test_stringified_numeric_fields_are_still_scored():
    # Regression: collectors that send "9" instead of 9 used to score nothing.
    stringified = {
        'type': 'decoy_asset_hit', 'distinct_decoys': '9', 'window_sec': '40',
        'user_agent': 'httpx/0.27 agent-loop', 'ui_interaction': 'none', 'hour': '2',
    }
    numeric = {
        'type': 'decoy_asset_hit', 'distinct_decoys': 9, 'window_sec': 40,
        'user_agent': 'httpx/0.27 agent-loop', 'ui_interaction': 'none', 'hour': 2,
    }
    assert tripwire.rule_score(stringified) == tripwire.rule_score(numeric)
    score, rules = tripwire.rule_score(stringified)
    assert 'burst_of_distinct_decoys' in rules and 'fast_sequence' in rules, (score, rules)
    assert 'off_hours_burst' in rules, (score, rules)


def test_off_hours_rule_accepts_string_hour_and_survives_odd_types():
    assert 'off_hours_burst' in tripwire.rule_score(
        {'type': 'canary_key_use', 'hour': '23'})[1]
    for odd in (True, None, 'abc', 1.5, [], {}):
        assert isinstance(tripwire.rule_score({'type': 'canary_key_use', 'hour': odd}), tuple)


def test_missing_input_file_exits_cleanly(tmp_path):
    # Regression: a missing file raised a traceback instead of a clean CLI error.
    result = subprocess.run(
        [sys.executable, os.path.join(HERE, '..', 'tripwire.py'), str(tmp_path / 'nope.jsonl')],
        capture_output=True, text=True)
    assert result.returncode == 2, result
    assert 'Traceback' not in result.stderr, result.stderr
    assert 'nope.jsonl' in result.stderr, result.stderr
