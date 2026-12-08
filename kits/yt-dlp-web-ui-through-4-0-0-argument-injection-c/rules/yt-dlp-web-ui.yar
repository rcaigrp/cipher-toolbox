rule yt_dlp_web_ui_vulnerable_build
{
    meta:
        description = "Identifies files belonging to a yt-dlp-web-ui build at or before v4.0.0 (the affected range for CVE-2026-147524). Static host-inventory artefact; it does not detect an attack."
        cve = "CVE-2026-147524"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-147524"
        score = "9.3"
    strings:
        $appname = "yt-dlp-web-ui" nocase
        $endpoint = "/api/v1/execPlaylist"
        $sanitizer = "argsSanitizer"
        $playlistdetect = "PlaylistDetect"
        $v4 = "v4.0.0"
    condition:
        // A file that carries the app name and at least one affected code-path
        // symbol, or the exact affected endpoint together with the app name.
        ($appname and any of ($sanitizer, $playlistdetect, $endpoint)) or
        ($appname and $v4 and $endpoint)
}

rule yt_dlp_web_ui_execplaylist_handler
{
    meta:
        description = "Marks the execPlaylist REST handler / playlist package strings from the affected v4.0.0 source tree (server/playlist/playlist.go, server/rest/container.go). Use for inventory and for confirming a host runs the affected build."
        cve = "CVE-2026-147524"
        author = "cipher"
        date = "2026-12-08"
        reference = "https://github.com/marcopiovanello/yt-dlp-web-ui/blob/v4.0.0/server/playlist/playlist.go"
    strings:
        $pkg = "server/playlist"
        $rest = "server/rest"
        $execplaylist = "execPlaylist"
        $execplaylistpath = "/api/v1/execPlaylist"
    condition:
        $execplaylist and any of ($pkg, $rest) and any of ($execplaylist, $execplaylistpath)
}

rule yt_dlp_web_ui_post_exploitation_artifacts
{
    meta:
        description = "Small text artefacts left behind when the yt-dlp-web-ui server user is used to write files or run commands. Matches plain-text files only; pair with process and file-integrity monitoring rather than treating a hit as proof of compromise."
        cve = "CVE-2026-147524"
        author = "cipher"
        date = "2026-12-08"
    strings:
        $a = "yt-dlp-web-ui" nocase
        $b = "execPlaylist"
        $c = "--postprocessor-args"
        $d = "--config-locations"
        $e = "--print"
        $f = "/tmp/"
    condition:
        $a and $b and any of ($c, $d, $e) and $f
}
