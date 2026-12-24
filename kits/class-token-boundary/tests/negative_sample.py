# Safe fixture: keys built with length-prefixed components joined by newlines.
import json

def build_session_scope(user_id: str, agent_id: str) -> str:
    # Canonical encoding: components are length-prefixed and the record
    # separator (newline) cannot appear inside either component, so the
    # string re-parses unambiguously.
    return "%d:%s\n%d:%s" % (len(user_id), user_id,
                             len(agent_id), agent_id)

def tenant_key(a, b, c):
    # Canonical encoding via JSON list: one value, unambiguous parse.
    return json.dumps([a, b, c], separators=(",", ":"))
