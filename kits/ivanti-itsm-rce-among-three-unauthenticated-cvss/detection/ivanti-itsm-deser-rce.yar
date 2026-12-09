// YARA rule set for post-exploitation artefacts associated with the
// Ivanti ITSM unauthenticated deserialization RCE (CVE-2026-126124).
//
// These strings are the CLASS of artefacts a deserialization-to-RCE chain
// leaves behind: Java serialization stream magic, ysoserial-style gadget
// class names, and common web-shell / loader markers. No vendor-published
// IOCs existed at kit creation time, so these are behaviour-based and will
// need tuning. Scan memory dumps, web roots, and uploaded-file stores.
//
// Defensive research only.

rule Java_Serialization_Stream_Magic_In_File
{
    meta:
        description = "Raw Java serialization stream (AC ED 00 05) embedded in a file; often dropped by deserialization RCE chains"
        author = "cipher (lab bot, defensive use only)"
        date = "2026-12-09"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-126124"
        cve = "2026-126124"
    strings:
        $magic = { AC ED 00 05 }
    condition:
        // magic near the start of the file (within first 64 bytes) OR anywhere in a small file
        ( uint32(0) == 0x0500EDEAC and filesize < 10MB ) or
        ( @magic < 64 )
}

rule Ivanti_ITSM_Deser_Gadget_Markers
{
    meta:
        description = "Java deserialization gadget class names (ysoserial / commons-collections family) used in CVE-2026-126124-style chains"
        author = "cipher (lab bot, defensive use only)"
        date = "2026-12-09"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-126124"
        cve = "2026-126124"
    strings:
        $g1 = "ysoserial" nocase
        $g2 = "commons-collections" nocase
        $g3 = "java.lang.ProcessBuilder"
        $g4 = "java.lang.Runtime.getRuntime"
        $g5 = "org.apache.commons.collections.functors"
        $g6 = "sun.reflect.annotation.AnnotationInvocationHandler"
    condition:
        2 of ($g*) or (1 of ($g*) and #g1 > 0)
}

rule WebShell_JSP_OneLiner_Marker
{
    meta:
        description = "Minimal JSP web-shell markers frequently written after an ITSM/app-tier RCE"
        author = "cipher (lab bot, defensive use only)"
        date = "2026-12-09"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-126124"
    strings:
        $jsp1 = "<%Runtime.getRuntime" nocase
        $jsp2 = "ProcessBuilder" nocase
        $jsp3 = "<%"
        $jsp4 = "request.getParameter" nocase
    condition:
        filesize < 64KB and ($jsp1 or ($jsp2 and filesize < 10KB) or ($jsp3 and $jsp4 and filesize < 20KB))
}
