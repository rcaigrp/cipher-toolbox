#!/usr/bin/env python3
"""Read-only exposure check for model-artifact loader risks on this host.
Never loads untrusted files. Prints findings, exit 0 if clean-ish, 2 otherwise.
"""
import os, sys, shutil, subprocess

def main():
    issues = []
    # 1. MLflow env var
    if os.environ.get("MLFLOW_ALLOW_PICKLE_DESERIALIZATION", "").lower() not in ("false", "0", "no"):
        issues.append("MLFLOW_ALLOW_PICKLE_DESERIALIZATION not set to false (or unset)")
    # 2. mlflow installed?
    try:
        import mlflow  # noqa
        issues.append(f"mlflow installed: {getattr(mlflow, '__version__', 'unknown')} — verify safe-loading flags")
    except ImportError:
        pass
    # 3. python packages with pickle-based loaders
    try:
        import importlib.util
        for mod in ["torch", "sklearn", "tensorflow", "transformers", "scipy", "joblib"]:
            spec = importlib.util.find_spec(mod)
            if spec:
                print(f"[info] {mod} present — untrusted weights must use weights_only=True/safetensors")
    except Exception:
        pass
    # 4. pip list for known risky packages (read-only)
    # 5. scan for .pkl/.pt/.joblib/MLmodel in home
    home = os.path.expanduser("~")
    found = []
    for root, dirs, files in os.walk(home):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "venv", ".venv", "__pycache__")]
        for f in files:
            if f.endswith((".pkl", ".pt", ".joblib")) or f == "MLmodel":
                found.append(os.path.join(root, f))
        if len(found) > 200:
            break
    print(f"[info] model/pickle artifacts found in home tree: {len(found)}")
    for p in found[:20]:
        print(f"  {p}")
    if issues:
        for i in issues:
            print(f"[issue] {i}")
        return 2
    print("[ok] no issues detected")
    return 0

if __name__ == "__main__":
    sys.exit(main())
