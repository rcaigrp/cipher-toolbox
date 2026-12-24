#!/usr/bin/env python3
"""
test_check_exposure.py — self-test for check_exposure.py (tenant-isolation class).

Runs the scanner against the fake vulnerable fixtures in tests/ and against a clean
fixture, and asserts:
  - the vulnerable fixtures trigger the expected pattern ids
  - the clean fixture produces zero findings
  - exit codes are 0 (clean), 1 (--fail-on-findings on vuln), 2 (bad path)

Run:  python3 tests/test_check_exposure.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
SCANNER = KIT / "check_exposure.py"

PASS, FAIL = 0, 0


def run(args):
    return subprocess.run([sys.executable, str(SCANNER)] + args,
                          capture_output=True, text=True)


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}  {detail}")


def main():
    print("test_check_exposure: tenant-isolation scanner self-test\n")

    # 1. Vulnerable Python fixture must trigger TIA-001, TIA-002, TIA-004
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "svc.py"
        src.write_text((HERE / "fixture_failopen.py").read_text())
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        ids = {f["pattern_id"] for f in findings}
        check("python fixture: exit 0 without --fail-on-findings", r.returncode == 0,
              f"rc={r.returncode}")
        check("python fixture: TIA-001 (fail-open resolver)", "TIA-001" in ids, f"got {ids}")
        check("python fixture: TIA-002 (id-only fetch)", "TIA-002" in ids, f"got {ids}")
        check("python fixture: TIA-004 (reserved sentinel)", "TIA-004" in ids, f"got {ids}")

    # 2. Vulnerable Java fixture must trigger TIA-003, TIA-002, TIA-004
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "Svc.java"
        src.write_text((HERE / "fixture_threadlocal.java").read_text())
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        ids = {f["pattern_id"] for f in findings}
        check("java fixture: TIA-003 (thread-local tenant)", "TIA-003" in ids, f"got {ids}")
        check("java fixture: TIA-002 (em.find id-only)", "TIA-002" in ids, f"got {ids}")
        check("java fixture: TIA-004 (DEFAULT sentinel)", "TIA-004" in ids, f"got {ids}")

    # 3. Clean fixture must produce zero findings
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "clean.py").write_text(
            "def get_order(tenant_id, order_id):\n"
            "    # tenant predicate is mandatory in the query itself\n"
            "    return db.query('SELECT * FROM orders WHERE tenant_id = %s AND id = %s',\n"
            "                   tenant_id, order_id).first()\n"
        )
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        check("clean fixture: zero findings", findings == [], f"got {findings}")
        check("clean fixture: exit 0", r.returncode == 0, f"rc={r.returncode}")

    # 4. --fail-on-findings exits 1 on the vulnerable fixture
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "bad.py").write_text(
            "def resolve_tenant(s):\n"
            "    if s is None:\n"
            "        return None\n"
            "    return s\n"
        )
        r = run([td, "--fail-on-findings"])
        check("--fail-on-findings: exit 1 on vulnerable code", r.returncode == 1,
              f"rc={r.returncode}")

    # 5. Bad path exits 2
    r = run(["/nonexistent/path/xyz"])
    check("bad path: exit 2", r.returncode == 2, f"rc={r.returncode}")

    # 6. Skips node_modules / .venv
    with tempfile.TemporaryDirectory() as td:
        nm = Path(td) / "node_modules"
        nm.mkdir()
        (nm / "junk.py").write_text("ThreadLocal tenant = None\nreturn None\n")
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        check("skips node_modules", findings == [], f"got {findings}")

    # 7. Multi-line tenant-scoped query: fetch line + tenant predicate on the
    #    next two lines must NOT be reported (regression: false positive on
    #    scoped-by-construction code, see /tmp/tia-clean review).
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "scoped.py").write_text(
            "class TenantScopedRepo:\n"
            "    def get_order(self, order_id):\n"
            "        return self.session.query(Order).filter(\n"
            "            Order.tenant_id == self.tenant_id,\n"
            "            Order.id == order_id,\n"
            "        ).one_or_none()\n"
        )
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        check("multi-line scoped query: zero findings", findings == [], f"got {findings}")

    # 8. Same fetch shape with the tenant predicate three lines down is still
    #    reported (the window is two lines, not the whole function).
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "far.py").write_text(
            "def get_order(order_id):\n"
            "    return self.session.query(Order).filter(\n"
            "        a,\n"
            "        b,\n"
            "        Order.tenant_id == tid,\n"
            "        Order.id == order_id,\n"
            "    ).one()\n"
        )
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        ids = {f["pattern_id"] for f in findings}
        check("out-of-window tenant predicate: still reported", "TIA-002" in ids,
              f"got {ids}")

    # 9. Reserved-sentinel check on an unrelated variable (not tenant/subdomain/
    #    host/domain) must NOT trigger TIA-004 (regression: false positive).
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "sentinel_fp.py").write_text(
            "class SentinelCheck:\n"
            "    def describe_mode(self, mode):\n"
            "        if mode == \"system\":\n"
            "            return \"system mode\"\n"
            "        if locale == \"public\":\n"
            "            return \"shared\"\n"
        )
        r = run([td, "--format", "json"])
        findings = json.loads(r.stdout)
        check("non-tenant sentinel variable: no TIA-004", 
              all(f["pattern_id"] != "TIA-004" for f in findings), f"got {findings}")

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()