rule CVE_2026_145672_callback_keys {
  meta:
    description = "Flags request bodies/log lines containing CVE-2026-145672 callback keys"
    threat = "CVE-2026-145672"
  strings:
    $a = "standard_callback_dynamic_params"
    $b = "gcs_path_service_account"
    $c = "success_callback"
    $d = "failure_callback"
    $e = "callbacks"
  condition: any of ($a,$b,$c,$d,$e)
}
