import "elf"

/*
 * YARA rules - Mysoft Kargo CRM SQLi family (CVE-2026-19235 / CVE-2026-19236)
 *
 * No malware family, hash or file IOC for this vulnerability exists in the
 * public advisories (confirmed: no public PoC). These rules target the
 * ARTIFACTS a successful SQLi-to-command-execution chain would leave on disk
 * or in memory, which is where YARA is actually useful here:
 *   - dropped SQL dump / exfiltration files containing schema names
 *   - scripted command-execution wrappers referencing xp_cmdshell or
 *     OS-command bridging strings used by SQLi-to-shell tooling
 *   - suspicious ELF/PE staged by a web or DB service account
 *
 * Strings used are generic SQLi/DB-bridging literals, not exploit code.
 * Scan: web roots, temp dirs, and memory of hosts running Kargo CRM < 04.0268.
 */

rule KargoCRM_SQLi_Dropped_SQL_Dump
{
    meta:
        description = "SQL dump or schema-extraction artifact consistent with exploitation of CVE-2026-19235/19236 on Kargo CRM"
        author = "cipher (Ryan's lab)"
        date = "2026-12-23"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-19235"
        cve = "2026-19235"
    strings:
        $schema1 = "information_schema" nocase
        $dump1 = "INSERT INTO" nocase
        $dump2 = "CREATE TABLE" nocase
        $tbl1 = "sysobjects" nocase
        $tbl2 = "pg_catalog" nocase
        $tbl3 = "mysql.user" nocase
    condition:
        // A file that looks like a database dump or schema map, with at least
        // two independent schema/system-table markers.
        (filesize < 200MB) and
        $schema1 and
        2 of ($dump1, $dump2, $tbl1, $tbl2, $tbl3)
}

rule KargoCRM_SQLi_CmdExec_Bridge_Strings
{
    meta:
        description = "Script/binary containing SQLi-to-OS-command bridging strings (xp_cmdshell, sp_execute, shell-out wrappers) - CVE-2026-19236 escalation artifact"
        author = "cipher (Ryan's lab)"
        date = "2026-12-23"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-19236"
        cve = "2026-19236"
    strings:
        $xp1 = "xp_cmdshell" nocase
        $xp2 = "sp_executeexternalscript" nocase
        $sh1 = "cmd /c" nocase
        $sh2 = "powershell -e" nocase
        $sh3 = "/bin/sh -c" nocase
        $sql1 = "EXEC(" nocase
        $sql2 = "UNION SELECT" nocase
    condition:
        // Command-bridging string PLUS a SQL execution context string:
        // typical of a wrapper script/binary left by SQLi-to-RCE tooling.
        ( $xp1 or $xp2 or $sh1 or $sh2 or $sh3 ) and ( $sql1 or $sql2 )
}

rule KargoCRM_SQLi_Staged_Binary_In_Webroot
{
    meta:
        description = "ELF executable placed under a typical web root - possible post-exploitation staging after Kargo CRM SQLi"
        author = "cipher (Ryan's lab)"
        date = "2026-12-23"
    strings:
        $e = { 7F 45 4C 46 }
    condition:
        $e at 0 and
        uint32(0) == 0x464C457F and
        // crude heuristic: ELF found while scanning web dirs (use file path
        // filters in your scanner, e.g. -s on /var/www /srv /opt)
        filesize < 50MB
}
