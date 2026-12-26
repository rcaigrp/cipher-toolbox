// YARA content for CVE-2026-160205 — dots.ocr demo/demo_gradio_batch.py
//
// What this detects: the vulnerable SOURCE FILE itself, plus the shape of the
// dangerous pattern ("filtered __builtins__ dict handed to exec() while real
// module objects are injected alongside it"). It does NOT detect an exploit —
// no public exploit exists for this CVE and none is written here.
//
// Use cases
//   * scan a checkout / container image / backup for an unpatched copy of the
//     demo (there is no fixed upstream release, so "found" == "unpatched")
//   * scan memory of a machine that ran the demo, to find the loaded module
//   * a generic hunt for the restricted-builtins anti-pattern in your own code
//
// Verified with yara-python 4.5.4 against the samples/ folder — see tests/.

rule dots_ocr_gradio_batch_demo_unpatched {
    meta:
        description = "Unpatched dots.ocr batch Gradio demo (demo/demo_gradio_batch.py) with the restricted-builtins sandbox and exec() of user-supplied code"
        author = "cipher (Ryan's lab)"
        date = "2026-12-26"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-160205"
        cve = "CVE-2026-160205"
        // The file has never been modified upstream: added in 06a4a1b
        // (2025-08-26); newest master commit checked 36d7248 (2026-12-26).
        note = "No fixed release exists; a match means unpatched."
        severity = "critical"
        affected_commit = "36d7248878f181c6257dc1cbd799ae940970444f"

    strings:
        // the sandbox helper and its call sites
        $fn_safe_builtins = "def _safe_builtins" nocase
        $ns_builtins = "__builtins__\": _safe_builtins()"
        $exec_call = "exec(code, ns, ns)"

        // the objects injected next to the filtered builtins — the escape route
        $ns_path = "\"Path\": Path"
        $ns_io = "\"io\": io"

        // UI label of the panel that collects the user's script (Chinese
        // upstream); present in the default template / accordion label
        $label_script = "Python" fullword ascii

    condition:
        filesize < 2MB and
        $fn_safe_builtins and
        $exec_call and
        (2 of ($ns_path, $ns_io, $ns_builtins)) and
        #label_script < 40
}

rule restricted_builtins_exec_pattern {
    meta:
        description = "Generic: a filtered __builtins__ dictionary passed to exec()/eval() — the bug class behind CVE-2026-160205. Escapable via object introspection."
        author = "cipher (Ryan's lab)"
        date = "2026-12-26"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-160205"
        note = "Class-wide hunt rule. Expect false positives in any project that 'sandboxes' user code this way."
        severity = "high"

    strings:
        $builtins_key = "__builtins__"
        $exec_call = "exec("
        $eval_call = "eval("
        // an allow-list dict comprehension over builtins, e.g.
        // {k: base[k] for k in allow if k in base}
        $allow_list = "for k in allow"
        $builtins_dict = "base[k]"
        $getattr_builtins = "getattr(__builtins__"

    condition:
        filesize < 4MB and
        $builtins_key and
        ($exec_call or $eval_call) and
        ($allow_list or $builtins_dict or $getattr_builtins)
}

rule dots_ocr_batch_demo_in_memory {
    meta:
        description = "dots.ocr batch demo module present in the memory of a running process"
        author = "cipher (Ryan's lab)"
        date = "2026-12-26"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-160205"
        note = "Point at a core dump / process memory image (gcore, EDR memory scan)."
        severity = "critical"

    strings:
        $mod_name = "demo_gradio_batch"
        $fn_safe_builtins = "_safe_builtins"
        $exec_call = "exec(code, ns, ns)"
        $ns_path = "\"Path\": Path"

    condition:
        filesize < 64MB and
        $mod_name and
        ($fn_safe_builtins or $exec_call or $ns_path)
}
