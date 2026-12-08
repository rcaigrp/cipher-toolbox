/*
 * YARA for the NTLM-leak-on-parse class.
 *
 * Catches the LURE (a file whose purpose is to make a victim machine reach a remote path
 * while it is being parsed), not one CVE. Point it at mail-gateway stores, web roots,
 * download directories, ticket attachments and repo checkouts.
 *
 * Tested against the synthetic lures in test_files/ - see tests/run_tests.sh.
 *
 * Written for the YARA 4.2.3 build on this host. Three quirks of that build shape the rules
 * (each one was verified with a minimal one-rule test file):
 *   1. non-capturing groups (?:...) are not accepted -> plain capturing groups are used
 *      throughout, including the alternations in Svg_RemoteAsset_Reference;
 *   2. a "/" inside a [...] character class is mis-parsed as a rule terminator
 *      ("missing terminating ] for character class"), so no slash ever appears inside [];
 *   3. a character class mixing a backslash escape and a slash, e.g. [\\/], is also
 *      mis-parsed. Backslash matches are therefore written as \\\\ pairs OUTSIDE classes,
 *      and single characters get their own class, e.g. ["'] -> ["'] is fine but ["'\] is not.
 *
 * Defensive use only. No exploit code. No live UNC paths in these rules or fixtures:
 * every host in the fixtures is TESTSMB01.invalid.
 */

private rule RemotePathReference
{
    strings:
        // A UNC reference: two backslashes, a host component, a share separator.
        $unc  = /\\\\[A-Za-z0-9._-]{2,63}\\[A-Za-z0-9._$-]{1,80}/ ascii
        // file:// URI
        $furi = "file://" ascii nocase
        // An http(s) URL - only meaningful in combination with a file-type context.
        $http = /https?:\/\/[A-Za-z0-9._-]{2,120}[.][A-Za-z]{2,}/ ascii nocase
    condition:
        $unc or $furi or $http
}

// ---------------------------------------------------------------- Windows shell files

rule Lnk_ShellFile_RemoteReference
{
    meta:
        description = "Windows .LNK shell link carrying a remote (UNC or file://) reference - NTLM-leak-on-parse lure"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://www.zerodayinitiative.com/advisories/published/"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        // Shell link header magic: HeaderSize 4C 00 00 00 + LinkCLSID {00021401-0000-0000-C000-000000000046}
        $magic    = { 4C 00 00 00 01 14 02 00 00 00 00 C0 00 00 00 00 00 00 00 46 }
        $ida_list = "IDList" ascii
        $icon_ref = /[iI][cC][oO][nN][fF]?[iI][lL][eE]/ ascii
        // two backslashes, host, then a path separator (backslash)
        $remote   = /\\\\[A-Za-z0-9._-]{2,63}\\[A-Za-z0-9._$-]{1,80}/ ascii
        $furi     = "file://" ascii nocase
    condition:
        ($magic and ($remote or $furi)) or
        ($ida_list and $icon_ref and ($remote or $furi))
}

rule ShortcutFamily_RemotePath_Lure
{
    meta:
        description = "Shortcut-family file (.URL/.SCF/.library-ms) whose path or icon field is a remote reference"
        author = "cipher"
        date = "2026-12-08"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        $url_hdr     = "[InternetShortcut]" ascii nocase
        $scf_hdr     = "[Shell]" ascii nocase
        $library_hdr = "<Library" ascii nocase
        // A named path field whose value starts with two backslashes (UNC).
        $field_unc   = /(IconFile|IconIndex|URL|Target|path)\s{0,4}=\s{0,4}["']?\\\\/ ascii nocase
        // ... or with a file:// URI.
        $field_furi  = /(IconFile|IconIndex|URL|Target|path)\s{0,4}=\s{0,4}["']?file:\/\// ascii nocase
        // XML attribute form used by .library-ms
        $attr_unc    = /path\s{0,4}=\s{0,4}["']\\\\/ ascii nocase
    condition:
        ($url_hdr or $scf_hdr or $library_hdr) and
        ($field_unc or $field_furi or $attr_unc)
}

// ---------------------------------------------------------------- image / metafile parsers

rule Metafile_RemotePath_Lure
{
    meta:
        description = "EMF/WMF metafile with an embedded remote path reference (ZDI-26-1220 / ZDI-26-1221 class)"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://www.zerodayinitiative.com/rss/published/"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        $emf_magic = " EMF" ascii
        $wmf_magic = { 01 00 09 00 00 03 }
        $remote    = /\\\\[A-Za-z0-9._-]{2,63}\\[A-Za-z0-9._$-]{1,80}/ ascii
        $furi      = "file://" ascii nocase
    condition:
        ($emf_magic or $wmf_magic) and ($remote or $furi)
}

rule Svg_RemoteAsset_Reference
{
    meta:
        description = "SVG document referencing a remote icon/asset - dev-tooling variant (CVE-2026-123856 shape)"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-123856"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        $svg   = "<svg" ascii nocase
        $use   = /(xlink:)?(href|src)\s{0,4}=\s{0,4}["'](\\\\|file:\/\/|https?:\/\/)/ ascii nocase
        $asset = /(image-href|filter-href|pattern-href|font-href)\s{0,4}=\s{0,4}["'](\\\\|file:\/\/|https?:\/\/)/ ascii nocase
    condition:
        $svg and (#use > 0 or #asset > 0)
}

// ---------------------------------------------------------------- repo / archive variant

rule RepoUncSymlinkTarget
{
    meta:
        description = "Git repo or archive containing a symlink whose target is a UNC or file:// path"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-123532"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        $git_index    = "DIRC" ascii
        $symlink_mode = /120000|120777/ ascii
        $remote       = /\\\\[A-Za-z0-9._-]{2,63}\\[A-Za-z0-9._$-]{1,80}/ ascii
        $furi         = "file://" ascii nocase
    condition:
        ($git_index or $symlink_mode) and ($remote or $furi)
}

// ---------------------------------------------------------------- XML namespace variant

rule XmlRemoteNamespaceReference
{
    meta:
        description = "XML document with a UNC or file:// namespace / schemaLocation (CVE-2023-40235 shape)"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2023-40235"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        $xml    = /<[?]xml/ ascii nocase
        $ns_unc = /(xmlns|schemaLocation|noNamespaceSchemaLocation)\s{0,4}=\s{0,4}["']\\\\/ ascii nocase
        $ns_fur = /(xmlns|schemaLocation|noNamespaceSchemaLocation)\s{0,4}=\s{0,4}["']file:\/\// ascii nocase
        $entity = /<![[]ENTITY/ ascii
    condition:
        $xml and ($ns_unc or $ns_fur or ($entity and RemotePathReference))
}

// ---------------------------------------------------------------- delivery-channel view

rule DeliveryChannel_ShellFileAttachment
{
    meta:
        description = "Delivery pattern: a shell/metafile attachment name inside a mail or feed body"
        author = "cipher"
        date = "2026-12-08"
        class = "ntlm-leak-on-parse"
        tlp = "WHITE"
    strings:
        $ext_lnk   = /\.lnk/i
        $ext_url   = /\.url/i
        $ext_scf   = /\.scf/i
        $ext_lib   = /\.library-ms/i
        $ext_emf   = /\.emf/i
        $ext_wmf   = /\.wmf/i
        $mbox_from = /^From:? /
        $mbox_subj = /^Subject:? /
    condition:
        ($ext_lnk or $ext_url or $ext_scf or $ext_lib or $ext_emf or $ext_wmf) and
        ($mbox_from or $mbox_subj)
}