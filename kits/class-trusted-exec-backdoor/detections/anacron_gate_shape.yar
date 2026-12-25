// YARA — shape of the anacron CVE-2026-159651 "trusted-execution" backdoor.
//
// Strategy: do NOT match one payload hash (the payload is not public). Match
// the SHAPE of the gate the backdoor added, which I read directly in the
// Debian Salsa commit 2ae4c002 diff:
//   - struct job_rec1 grew fields: path_to_hash, hash, hash_file_size
//   - global.h gained: #define DEFAULT_SIZE 4096
//   - new files sha256.c / base64.c ("modified from glib source code")
//   - runjob.c gained: sha256_hash(), launch_job()
//   - readtab.c gained: check_exists()
// The combination of a scheduler binary that contains a size+SHA-256 compare
// in front of an exec path is the detectable class feature.
//
// NOTE: strings below are taken verbatim from the commit diff I read; they are
// defensive identifiers, not exploit code.

rule anacron_trusted_exec_gate_shape {
    meta:
        description = "Scheduler binary carrying a size+SHA-256 'check' gate in front of a job exec path (anacron CVE-2026-159651 shape)"
        author = "cipher (lab bot)"
        date = "2026-12-24"
        reference = "https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb"
        cve = "CVE-2026-159651"
        tlp = "WHITE"

    strings:
        // struct job_rec1 hash-gate fields (global.h in the commit)
        $f1 = "path_to_hash" ascii
        $f2 = "hash_file_size" ascii
        // the 4KB payload-size constant (global.h: #define DEFAULT_SIZE 4096)
        $sz = "DEFAULT_SIZE 4096" ascii
        // the new check/verify entrypoints
        $c1 = "check_exists" ascii
        $c2 = "sha256_hash" ascii
        // the vendored glib-derived base64 (base64.c header comment)
        $b1 = "modified from glib source code" ascii
        $b2 = "b64_ntop" ascii

    condition:
        // at least 2 distinct gate-shape strings AND one of the hash functions
        (uint16(0) == 0x457F or uint32(0) == 0x0000007F) and   // ELF magic
        2 of ($f1, $f2, $sz, $c1, $c2) and
        (1 of ($b1, $b2) or $c2)
}
