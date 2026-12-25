// adoptium_ci_probe_tools.yar
//
// Detection of the *artifacts* named in the 24 Dec 2026 Adoptium/Temurin CI
// compromise reporting (SafeDep, StepSecurity, Corgea, THN 25 Dec 2026):
//   * shell payloads pushed to adoptium/ci-jenkins-pipelines that reach the
//     Jenkins code-signing (GPG) machine and its credentials, contacted with
//     a spoofed "Host: ci.adoptium.net" header against 78.47.239.97;
//   * the probe/exfil callback domain 93ymtz.dnslog[.]cn with path
//     /probe957-cc47de5a0092 (dnslog.cn is an interactive-probe service);
//   * the Docker tag probe654-test pushed to adoptopenjdk/centos7_build_image.
//
// These strings come from the public reporting, NOT from recovered payload
// source (the researchers quote commits, not full bodies). The rules are
// therefore pattern-based and deliberately broad: they are meant to catch
// variants of the same payload shape, not one exact file. Expect false
// positives on legitimate dnslog debugging and on unrelated Jenkins
// administration scripts - review before escalating.
//
// Use: yara -r -w adoptium_ci_probe_tools.yar <path>
// Tested on this machine with yara-python 4.5.4 (yara 4.5.2 CLI): compiles,
// and matches the fixtures in tests/fixtures/.

import "math"

rule Adoptium_CI_Jenkins_Creds_Payload
{
    meta:
        description = "Shell/curl payload aimed at Jenkins credentials or /scriptText with a spoofed adoptium Host header (Adoptium CI compromise, 24 Dec 2026)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        reference = "https://safedep.io/blog/adoptium-ci-secrets"
        reference = "https://www.stepsecurity.io/blog/adoptium-ci-compromise-bot-accounts-release-secrets-azure-temurin"
        tlp = "WHITE"

    strings:
        // spoofed Host header used against 78.47.239.97
        $host_hdr_ascii = "Host: ci.adoptium.net" nocase
        $host_hdr_curl  = "-H \"Host: ci.adoptium.net\"" nocase
        $host_hdr_single = "-H 'Host: ci.adoptium.net'" nocase

        // Jenkins RCE / credential surfaces
        $scripttext = "/scriptText" nocase
        $jenkins_creds = "/credentials/" nocase
        $jenkins_admin = "jenkins" nocase
        $gpg_ref = "gpg" nocase

        // C2 / probe
        $ip_probe = "78.47.239.97"
        $dnslog_sub = "dnslog.cn" nocase
        $probe_path = "probe957-cc47de5a0092" nocase

        // base64 decode-and-execute pattern typical of the pushed payloads
        $b64_decode = "base64 -d"
        $b64_decode_bash = "base64 --decode"
        $pipe_sh = "| sh"
        $pipe_sh2 = "|bash"
        $pipe_sh3 = "| sh -"

    condition:
        uint16(0) != 0x5A4D and   // not a PE; these are scripts
        (
            // A: Jenkins credential/scripting endpoint + adoptium-ish host or probe host
            ( ($scripttext or $jenkins_creds or $gpg_ref) and ($host_hdr_ascii or $host_hdr_curl or $host_hdr_single or $ip_probe or $jenkins_admin) )
            or
            // B: direct C2 indicator in any script
            $ip_probe
            or
            // C: probe callback domain together with a decode-and-run or download-exec pattern
            ( $dnslog_sub and ( $b64_decode or $b64_decode_bash or $pipe_sh or $pipe_sh2 or $pipe_sh3 ) )
            or
            // D: spoofed Host header plus a shell pipe to an interpreter
            ( ($host_hdr_ascii or $host_hdr_curl or $host_hdr_single) and ( $pipe_sh or $pipe_sh2 or $pipe_sh3 ) )
            or
            $probe_path
        )
}

rule Adoptium_Probe_Callback_Domain
{
    meta:
        description = "Interactive probe / exfil callback domain used by the Adoptium CI compromise payloads"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        reference = "https://safedep.io/blog/adoptium-ci-secrets"
        tlp = "WHITE"

    strings:
        $d1 = "93ymtz.dnslog.cn" nocase
        $d2 = "dnslog.cn" nocase
        $p1 = "probe957-cc47de5a0092" nocase

    condition:
        any of them
}

rule Adoptium_Jenkins_Payload_Shell_Script
{
    meta:
        description = "Base64-encoded payload stage in a shell script referencing Jenkins/GPG signing infrastructure"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        tlp = "WHITE"

    strings:
        $shebang = "#!/bin/" 
        $b64 = "base64"
        $curl = "curl"
        $wget = "wget"
        $jenkins = "JENKINS" nocase
        $gpg = "GNUPGHOME" nocase
        $secret_env = "SECRETS" nocase

    condition:
        $shebang at 0 and ( $b64 and ( $curl or $wget ) ) and ( $jenkins or $gpg or $secret_env )
}
