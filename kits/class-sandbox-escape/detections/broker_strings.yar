/*
broker_strings.yar — binary-triage aid for the sandbox-escape broker class.

NOT a malware rule. It answers one question during incident response:
"does this runtime/broker binary still contain the containment code paths
that the class relies on?"

Sections
  1  marker strings: seal-and-re-exec (runc_cloned:/proc/self/exe), memfd_create
  2  broker daemon strings (virtiofsd / gofer / 9p / shim / vhost)
  3  containment-disable option strings seen in over-permissive configs
     (--privileged, seccomp:unconfined, apparmor:unconfined, hostPID,
      hostpath, docker.sock)

Rules are independent; run all of them over /usr/bin, /usr/local/bin and your
runtime directory. A runtime that has NO rule-1 hit AND NO memfd reference is
the exposure case described in FORESIGHT.md section 3.

Strings are matched case-insensitively where case is not significant.
*/

import "pe"

rule Broker_ContainmentMarker_runc
{
    meta:
        description = "runc-style seal-and-re-exec marker in a runtime binary"
        reference = "see ../FORESIGHT.md, R6"
        author = "cipher (lab)"
    strings:
        $m1 = "runc_cloned" ascii
        $m2 = "/proc/self/exe" ascii
    condition:
        uint16(0) == 0x457F and $m1 and $m2
}

rule Broker_ContainmentMarker_memfd
{
    meta:
        description = "memfd_create based self-re-exec (cloned binaries) in a runtime binary"
        reference = "see ../FORESIGHT.md, R6"
        author = "cipher (lab)"
    strings:
        $a = "memfd_create" ascii
    condition:
        uint16(0) == 0x457F and $a
}

rule Sandbox_BrokerDaemon
{
    meta:
        description = "known host-side boundary broker daemon"
        author = "cipher (lab)"
    strings:
        $v1 = "virtiofsd" nocase
        $v2 = "virtio_fs" nocase
        $v3 = "vhost-user" nocase
        $g1 = "virtiofs" nocase
        $g2 = "gofer" nocase
        $p1 = "9p2000" nocase
        $p2 = "virtshare" nocase
        $s1 = "containerd-shim" nocase
        $s2 = "runc" nocase
        $s3 = "crun" nocase
        $s4 = "runsc" nocase
    condition:
        uint16(0) == 0x457F and 2 of them
}

rule Sandbox_ContainmentDisableStrings
{
    meta:
        description = "binary contains containment-override option strings (over-permissive runtime configs)"
        author = "cipher (lab)"
    strings:
        $p1 = "--privileged" nocase
        $p2 = "seccomp:unconfined" nocase
        $p3 = "seccomp=unconfined" nocase
        $p4 = "apparmor:unconfined" nocase
        $p5 = "hostPID" nocase
        $p6 = "hostIPC" nocase
        $p7 = "privileged: true" nocase
        $p8 = "docker.sock" ascii
        $p9 = "SYS_ADMIN" ascii
    condition:
        uint16(0) == 0x457F and 3 of them
}
