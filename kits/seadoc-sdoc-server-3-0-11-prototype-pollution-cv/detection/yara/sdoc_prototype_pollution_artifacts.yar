// CVE-2026-157897 - SeaDoc sdoc-server prototype pollution (through 3.0.11 / 2.0.15)
// Defensive detection of pollution-payload markers and the vendor's post-patch
// rejection log line. Scan: Node.js process memory/heap dumps, saved sdoc-server
// or Seafile logs, request captures, and crash/core files.
// Markers are the exact strings the vendor fix (commit 864c159) rejects and the
// strings named in the CVE/NVD description. No exploit code.

rule seadoc_sdoc_prototype_pollution_marker {
    meta:
        description = "Prototype-pollution marker strings (__proto__/constructor/prototype near slate ops) in a SeaDoc/sdoc context"
        cve = "CVE-2026-157897"
        cwe = "CWE-1321"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        severity = "critical"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-157897"
    strings:
        $proto = "__proto__"
        $ctor = "constructor"
        $setnode = "set_node"
        $insertnode = "insert_node"
        $updatedoc = "update-document"
    condition:
        ($proto or $ctor) and ($setnode or $insertnode or $updatedoc)
}

rule seadoc_sdoc_vendor_rejection_confirmed {
    meta:
        description = "Vendor post-patch rejection log: confirms enforcement is active (scan to verify the fix is loaded)"
        cve = "CVE-2026-157897"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        severity = "medium"
        reference = "https://github.com/haiwen/sdoc-server/commit/864c159b6a17431afcbaea3d290acde691a66f35"
    strings:
        $rejection = "Rejected unsafe document operations."
    condition:
        $rejection
}

rule seadoc_sdoc_polluted_path_array {
    meta:
        description = "Slate operation path array containing a dangerous key (exact vendor-rejected shapes)"
        cve = "CVE-2026-157897"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        severity = "high"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-157897"
    strings:
        $path_proto = "\"path\":[0,\"__proto__\"]"
        $path_ctor = "\"path\":[0,\"constructor\"]"
        $path_prototype = "\"path\":[0,\"prototype\"]"
    condition:
        any of them
}
