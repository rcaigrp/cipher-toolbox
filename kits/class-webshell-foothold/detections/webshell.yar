/*
  webshell.yar - defensive indicators for the webshell-foothold class.

  SCOPE AND HONEST CAVEATS (read before trusting this):
  * These are SHAPES, not hashes. A renamed and lightly edited webshell will not match.
    The behavioural Sigma rules (web service -> shell, file written into a web root) are
    the primary detector for this class; YARA is the triage accelerator for files you
    have already found or suspect.
  * Strings below are common webshell idioms (eval of decoded input, command execution
    sinks, obfuscation helpers). They also occur in legitimate code, so expect false
    positives on framework/library files and on uploaded user content. Treat a hit as
    "look at this file", never as "confirmed".
  * No exploit code here. The strings are inert patterns.
*/

rule Webshell_Generic_CodeExec_Sink
{
    meta:
        author = "Cipher (Ryan's lab)"
        description = "Generic: script file combining a decoding step with a command-execution sink"
        category = "webshell-foothold"
        confidence = "triage only - expect false positives"
    strings:
        // PHP command/eval sinks
        $p1 = "eval(" ascii
        $p2 = "base64_decode" ascii
        $p3 = "assert(" ascii
        $p4 = "shell_exec" ascii
        $p5 = "passthru" ascii
        $p6 = "system(" ascii
        $p7 = "proc_open" ascii
        $p8 = "gzuncompress" ascii
        $p9 = "str_rot13" ascii
        // ASPX
        $a1 = "System.Diagnostics.Process" ascii nocase
        $a2 = "fromBase64" ascii nocase
        // JSP
        $j1 = "Runtime.getRuntime" ascii
        $j2 = "ProcessBuilder" ascii
        // Python
        $y1 = "os.popen" ascii
        $y2 = "subprocess.getoutput" ascii
        $y3 = "pickle.loads" ascii
    condition:
        filesize < 200KB and
        (
            (2 of ($p*)) or
            (all of ($a*)) or
            (2 of ($j*)) or
            (2 of ($y*))
        )
}

rule Webshell_RequestParam_Controlled
{
    meta:
        author = "Cipher (Ryan's lab)"
        description = "Script reads an executable payload straight from a request parameter"
        category = "webshell-foothold"
        confidence = "triage only"
    strings:
        $r1 = "$_GET[" ascii
        $r2 = "$_POST[" ascii
        $r3 = "$_REQUEST[" ascii
        $r4 = "request.getParameter" ascii
        $r5 = "getParameter(" ascii
        $r6 = "argv[1]" ascii
        $exec1 = "eval" ascii
        $exec2 = "exec" ascii
        $exec3 = "assert" ascii
        $exec4 = "System.Diagnostics" ascii nocase
    condition:
        filesize < 200KB and
        (1 of ($r*)) and
        (1 of ($exec*))
}

rule Webshell_Obfuscation_Helpers
{
    meta:
        author = "Cipher (Ryan's lab)"
        description = "Obfuscation helpers typical of hand-built webshells"
        category = "webshell-foothold"
        confidence = "weak - strong FP risk, use as one signal among several"
    strings:
        $o1 = "gzinflate" ascii
        $o2 = "strrev(" ascii
        $o3 = "create_function(" ascii
        $o4 = "call_user_func" ascii
        $o5 = "hex2bin" ascii
        $o6 = "chr(." ascii
        $o7 = "\\x" ascii
        $o8 = "pack(" ascii
    condition:
        filesize < 50KB and
        3 of ($o*) and
        filesize < 20KB
}
