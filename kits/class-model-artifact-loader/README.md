# class-model-artifact-loader

## What
Class: ML model/artifact loaders that deserialize untrusted input (pickle, torch.load, joblib, MLmodel JSON, .pt).

## Detections
- sigma_detection.yml — flags process invocations of python/mlflow/mlserver with artifact extensions in cmdline.
- yara_detector.yar — source-code scan for pickle.load/torch.load/joblib.load calls.
- check_exposure.py — read-only host check. Runs with exit 0/2 (2 = issues found).

## Tested
- `python3 check_exposure.py` on this host: printed MLFLOW_ALLOW_PICKLE_DESERIALIZATION unset issue, exit 2.
