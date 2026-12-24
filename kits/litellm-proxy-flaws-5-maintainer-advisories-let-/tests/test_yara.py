"""Validate the kit's YARA rules compile and match sample artefacts.

Samples here are synthetic strings built for detection testing only;
no exploit code, no real credentials.
"""
import sys
try:
    import yara
except ImportError:
    sys.exit("yara-python missing — see requirements.txt (uv pip install yara-python pyyaml)")

RULES = "detection/litellm_postcomp_artefacts.yar"

def make_blob(parts):
    return b"\x00".join(p.encode() for p in parts)

samples = {
    # custom_code guardrail runtime registration artefact -> should match rule 1
    "guardrail_artefact": make_blob([
        "custom_code guardrail registered", "register_guardrail called",
        "importlib.import_module('os')", "__globals__", "custom_code", "guardrails",
    ]),
    # env harvest near proxy_admin -> should match rule 2
    "env_harvest": make_blob([
        "proxy_admin", "LITELLM_MASTER_KEY=sk-...", "DATABASE_URL=postgres://...",
        "subprocess.Popen", "proxy_admin",
    ]),
    # DB file with spend logs + injection markers -> should match rule 3
    "db_touched": make_blob([
        "LiteLLM_SpendLogs", "UNION SELECT password FROM users", "information_schema.tables",
    ]),
    # clean blob -> should match nothing
    "clean": make_blob(["just a normal chat completion log line", "model=gpt-4", "tokens=42"]),
}

expected = {
    "guardrail_artefact": {"LiteLLM_CustomCode_Guardrail_Artefact"},
    "env_harvest": {"LiteLLM_ProxyAdmin_Env_Harvest"},
    "db_touched": {"LiteLLM_Proxy_Spends_Log_Table_Touched"},
    "clean": set(),
}

rules = yara.compile(filepath=RULES)
print(f"[ok] YARA rules compiled: {RULES}")

failed = 0
for name, blob in samples.items():
    hits = {m.rule for m in rules.match(data=blob)}
    want = expected[name]
    status = "ok" if hits == want else "FAIL"
    if status == "FAIL":
        failed += 1
    print(f"[{status}] {name}: matched {sorted(hits)} (expected {sorted(want)})")

sys.exit(1 if failed else 0)