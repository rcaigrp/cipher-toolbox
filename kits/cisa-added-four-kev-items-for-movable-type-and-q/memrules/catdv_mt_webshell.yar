/*
 Behavioral YARA: web-shell patterns relevant to the CatDV / Movable Type
 exploitation chains (CISA KEV 2026-12-23). THN reported the CatDV chain
 wrote files; no confirmed filenames/paths were published, so these rules
 match GENERIC web-shell code patterns plus Movable Type-specific abuse
 (mt-wizard.cgi command injection -> command execution artifacts).

 Use on: web root snapshots, CatDV app directories, /tmp and /var/tmp on
 Linux hosts, and (after string extraction) memory images.

 Tuning: strings are deliberately narrow so they fire on obfuscated shells
 too. Review every hit manually before declaring an incident.
*/

rule MT_Wizard_CGI_Command_Injection_Artifact
{
    meta:
        description = "Movable Type mt-wizard.cgi command injection aftermath (CVE-2026-125615): script writing common command-execution wrapper artifacts"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        reference = "https://www.cve.org/CVERecord?id=CVE-2026-125615"
        severity = "critical"
    strings:
        $wizard = "mt-wizard.cgi" ascii nocase
        $cmd1 = "system(" ascii
        $cmd2 = "exec(" ascii
        $cmd3 = "passthru(" ascii
        $cmd4 = "shell_exec(" ascii
        $shellmeta = "/bin/sh -c" ascii nocase
        $shellmeta2 = "cmd.exe /c" ascii nocase
    condition:
        $wizard and (any of ($cmd*) or any of ($shellmeta*))
}

rule WebShell_Generic_PHP_EvalExec
{
    meta:
        description = "Generic PHP web-shell: eval/base64 decode + command execution (post-exploitation file writes)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        severity = "high"
    strings:
        $php1 = "<?php" ascii
        $fn1 = "eval(" ascii
        $fn2 = "base64_decode(" ascii
        $fn3 = "assert(" ascii
        $fn4 = "system(" ascii
        $fn5 = "exec(" ascii
        $fn6 = "passthru(" ascii
        $fn7 = "shell_exec(" ascii
        $fn8 = "popen(" ascii
        $fn9 = "proc_open(" ascii
    condition:
        $php1 and (any of ($fn1,$fn2,$fn3)) and any of ($fn4,$fn5,$fn6,$fn7,$fn8,$fn9)
}

rule WebShell_Generic_JSP_EvalExec
{
    meta:
        description = "Generic JSP web-shell pattern (CatDV runs on JVM - relevant to the CatDV 'write files' chain)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        severity = "high"
    strings:
        $jsp1 = "<%" ascii
        $jsp2 = "Runtime.getRuntime" ascii
        $jsp3 = "ProcessBuilder" ascii
        $jsp4 = "exec(" ascii
        $jsp5 = "java.net.URL" ascii
    condition:
        $jsp1 and ($jsp2 or $jsp3) and ($jsp4 or $jsp5)
}

rule Movable_Type_Wizard_Shell_Dropper
{
    meta:
        description = "File dropped that references mt-wizard.cgi AND a command shell - likely dropper/webshell tied to CVE-2026-125615 exploitation"
        author = "cipher (Ryan's lab)"
        date = "2026-12-24"
        severity = "critical"
    strings:
        $wiz = "mt-wizard" ascii nocase
        $sh1 = "/bin/bash" ascii
        $sh2 = "/bin/sh" ascii
        $sh3 = "powershell" ascii nocase
        $sh4 = "wget http" ascii nocase
        $sh5 = "curl http" ascii nocase
    condition:
        $wiz and any of ($sh*)
}
