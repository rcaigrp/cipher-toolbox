# Foresight: ML model artifact loader deserialization (pickle/code-injection)

## Pattern
MLflow (and similar ML-artifact tooling) loads model artifacts through Python pickle / YAML/JSON config with dynamic code. Many flavors (PyTorch, XGBoost, TensorFlow, Spark, LlamaIndex, PyFunc) each had their own loader path; each path was independently exploitable via CWE-502 / code injection. This week: ZDI-26-1201..1208 (8 advisories), plus CVE-2026-118623 (pickle artifact, CWE-502) and CVE-2026-96775 (dspy flavor, CWE-502, 8.8).

Class: "model/artifact loader" = untrusted data parsed by code that can instanciate objects or call functions. Variant analysis: the same pattern exists in Keras/TF SavedModel, ONNX custom ops, PyTorch weights (with weights_only=False), Scikit-learn pickles, Ray/Dolphin, and the MLServer/Seldon runtime. Any tool that takes a `.pkl`/`.pt`/`.joblib`/`.onnx`/`MLmodel` file from an untrusted source and loads it is at risk.

## Why more is coming
MLOps adoption expands; every new model loader / flavor is a new pickle path. AI-assisted bug hunting finds these faster.

## Early-warning signs
ZDI upcoming advisories, mailing lists, release notes silently adding safe-loading flags.

## What to do now
- Set MLFLOW_ALLOW_PICKLE_DESERIALIZATION=False (or equivalent) globally; audit all ML libraries for the config flag.
- Require weights_only=True / safetensors / onnx for untrusted models.
- Inventory all model-loaded entrypoints (serving, training, inference pipelines) and the artifact sources.
- Monitor for new pickle-code-injection CVE waves; pin mlflow and flavor SDKs.

## Confidence
HIGH on the class, HIGH that more loader CVEs follow; exact which products are next is uncertain.
