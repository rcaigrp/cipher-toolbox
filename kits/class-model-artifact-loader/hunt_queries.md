# Hunt queries
- Grep host tree: `grep -R "pickle.load\|torch.load\|joblib.load\|mlflow.pyfunc" --include=*.py .` — find every call site; verify weights_only=True or allowlist.
- Find ML artifact files outside allowlist: `find . -name '*.pkl' -o -name '*.pt' -o -name '*.joblib' -o -name 'MLmodel'` — verify source and handling.
- Env: `env | grep -i 'MLFLOW_ALLOW_PICKLE\|SAFETENSORS\|WEIGHTS_ONLY'` — expect False/True.
