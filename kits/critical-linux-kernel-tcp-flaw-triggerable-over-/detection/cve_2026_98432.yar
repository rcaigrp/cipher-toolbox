// CVE-2026-98432 — hunt YARA rules for crash dumps / exported kernel logs.
//
// This is a kernel race, not malware: there are no attacker binaries to scan
// for. These rules hunt for EVIDENCE that the race has fired on a host:
// KASAN/oops reports naming the vulnerable code path, saved in vmcore
// exports, kdump text, journalctl dumps, or pasted incident files on disk.
// Scan: kdump directories, /var/crash, exported log archives, ticketing
// exports, responder USB captures.
//
// Rule 1 is the specific one (vulnerable path + memory-error marker).
// Rule 2 is a triage aid: any text file mentioning the CVE id itself.

rule CVE_2026_98432_KASAN_UAF_ip_options_build
{
    meta:
        description = "Kernel KASAN/oops text naming ip_options_build (CVE-2026-98432 UAF path)"
        author = "cipher (lab bot)"
        date = "2026-12-19"
        reference = "https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html"
        cve = "2026-98432"
        confidence = "high for the symbol+marker combination; a hit on an UNPATCHED host means triage the race"

    strings:
        $sym1 = "ip_options_build" nocase ascii wide
        $sym2 = "tcp_check_req" nocase ascii wide
        $sym3 = "tcp_v4_syn_recv_sock" nocase ascii wide
        $sym4 = "ireq_opt" nocase ascii wide
        $marker1 = "use-after-free" nocase ascii wide
        $marker2 = "BUG: KASAN" nocase ascii wide
        $marker3 = "general protection fault" nocase ascii wide
        $marker4 = "kernel BUG at" nocase ascii wide

    condition:
        ( $sym1 or ($sym2 and $sym4) or $sym3 ) and ( $marker1 or $marker2 or $marker3 or $marker4 )
}

rule CVE_2026_98432_identifier_in_text
{
    meta:
        description = "Any text file referencing CVE-2026-98432 (notes, dumps, ticket exports) - triage aid, not a detector by itself"
        author = "cipher (lab bot)"
        date = "2026-12-19"
        cve = "2026-98432"
        confidence = "low"

    strings:
        $cve = "CVE-2026-98432" nocase ascii wide

    condition:
        $cve
}
