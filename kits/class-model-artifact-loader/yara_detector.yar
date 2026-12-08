rule MLModelArtifact_Pickle_Loader {
  meta:
    description = "Detects calls/loads of pickle/model artifacts outside safe allowlist"
  strings:
    $p = "pickle.load"
    $t = "torch.load"
    $m = "joblib.load"
  condition:
    any of ($p, $t, $m)
}
