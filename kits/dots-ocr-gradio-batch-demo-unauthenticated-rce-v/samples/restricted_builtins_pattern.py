# -*- coding: utf-8 -*-
"""Sample: the RESTRICTED-BUILTINS pattern from dots.ocr demo/demo_gradio_batch.py.

This file is a defensive fixture, not a working demo. It reproduces only the
*shape* of the vulnerable code so that YARA/Sigma/grep content can be tested
against it:

  * a _safe_builtins()-style allow-list over the real builtins,
  * module objects (pathlib.Path, io) injected next to that filtered dict,
  * exec() of a caller-supplied string,
  * a grader-free stub instead of gradio, so nothing here can be launched.

It contains NO exploit, NO sandbox escape, and is never executed by the kit's
tests (tests only read the bytes). Do not run it.
"""

from pathlib import Path
import io
import json
import re
import math
import datetime


def _safe_builtins():
    base = (
        __builtins__
        if isinstance(__builtins__, dict)
        else getattr(__builtins__, "__dict__", {})
    )
    allow = [
        "abs", "min", "max", "sum", "len", "range", "enumerate", "map",
        "filter", "zip", "list", "dict", "set", "tuple", "str", "int",
        "float", "bool", "print", "any", "all", "sorted",
    ]
    return {k: base[k] for k in allow if k in base}


def run_user_script(script_code: str):
    """Fixture stand-in for the demo's script runner. NOT executed by tests."""
    ns = {
        "__builtins__": _safe_builtins(),
        "json": json,
        "re": re,
        "math": math,
        "datetime": datetime,
        "Path": Path,
        "io": io,
    }
    code = script_code or ""
    exec(code, ns, ns)          # <-- the injection sink (CVE-2026-160205)
    return ns.get("RESULT")


if __name__ == "__main__":      # pragma: no cover - never runs
    # The upstream demo binds here; this fixture only shows the literal.
    print("stub launcher, would call app.launch(server_name=\"0.0.0.0\", server_port=7860)")
