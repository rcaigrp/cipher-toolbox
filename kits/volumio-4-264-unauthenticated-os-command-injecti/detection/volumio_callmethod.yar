/*
 CVE-2026-160415 class: identify VULNERABLE volumio3-backend installs from
 their on-disk JavaScript, and flag the broader "unauthenticated RPC dispatch +
 execSync on client data" code class for variant hunting.

 Scope: scan the Volumio backend source tree (e.g. /data/volumio, /opt, or a
 deployed volumio3-backend checkout) for the pre-fix patterns that PR #368
 (commit 96d25e92be38834f207995ad86274a4f4aa36dbc) removed.

 These are static code-pattern rules for inventory and variant analysis.
 They do not detect exploitation — use the Sigma rules + hunt.md for that.
 False positives are possible on forked/derived code; confirm the version.
*/

rule volumio_backend_callmethod_noauth_dispatch
{
    meta:
        description = "volumio3-backend Socket.IO callMethod dispatch without auth (pre-4.264 vulnerable pattern)"
        author = "cipher (lab bot), defensive kit"
        date = "2026-12-26"
        reference_cve = "CVE-2026-160415"
        reference_fix = "https://github.com/volumio/volumio3-backend/commit/96d25e92be38834f207995ad86274a4f4aa36dbc"
        hash_vulnerable_app_index = "bfc5bc242ecdc0e4bdda1dd5eadf831638dd0a94"
        severity = "critical"
        tlp = "WHITE"

    strings:
        // The generic plugin method dispatcher: executeOnPlugin runs
        // thisPlugin[method](data) with the method name straight from the
        // client (app/index.js, pre-fix ~L1090-1102).
        $dispatch = /thisPlugin\s*\[[^\]\n]{1,60}\]\s*\(/
        // The Socket.IO event registration for callMethod (websocket handler).
        $callmethod_event = /socket\.on\(\s*['"]callMethod['"]/
        // The vulnerable system plugin methods that built shell strings.
        $settimezone = /setTimezone\s*[=:]\s*(function|\()/
        $sethostname = /setHostname\s*[=:]\s*(function|\()/
        // Post-fix marker: an auth/session/token gate near the dispatch.
        // Its presence means the unauthenticated-dispatch pattern is gone.
        $auth_gate = /(isAuthenticated|session|token|auth[A-Za-z]*)/

    condition:
        // dispatch reachable, no auth gate in the same file, and either a
        // shell-building method present or the callMethod event wired to it
        ($dispatch and not $auth_gate and ($settimezone or $sethostname))
        or ($callmethod_event and $dispatch and not $auth_gate)
}

rule volumio_backend_execsync_client_data_class
{
    meta:
        description = "execSync/exec on an interpolated template or concatenation - the shell-injection code class fixed in PR #368 (variant hunting beyond volumio)"
        author = "cipher (lab bot), defensive kit"
        date = "2026-12-26"
        reference_cve = "CVE-2026-160415"
        severity = "high"
        tlp = "WHITE"

    strings:
        // execSync(`...${x}...`) or execSync('...' + x) - shell string built
        // from a variable. The fix replaced these with execFileSync.
        $execsync_tpl = /execSync\s*\(\s*`[^`]*\$\{/
        $execsync_cat = /execSync\s*\(\s*['"][^'"]*['"]\s*\+/
        $execsync_var = /execSync\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*[,)]/
        // crash-report plugin's sendCrashReport also used execSync (fixed in
        // the same PR) - catch the name in case other forks kept it.
        $crashreport = /sendCrashReport/
        // sudo in the same file widens impact to root (as in the advisory).
        $sudo = /sudo\s/

    condition:
        ($execsync_tpl or $execsync_cat or $execsync_var) and #sudo >= 1
        or ($crashreport and ($execsync_tpl or $execsync_cat))
}

rule volumio_backend_fixed_marker_execfile
{
    meta:
        description = "POST-FIX marker: execFileSync usage introduced by PR #368 - presence suggests a patched build (verify version separately)"
        author = "cipher (lab bot), defensive kit"
        date = "2026-12-26"
        reference_cve = "CVE-2026-160415"
        severity = "informational"
        tlp = "WHITE"

    strings:
        $execfile = /execFileSync\s*\(/
        $auth_check = /(callMethod|executeOnPlugin)[\s\S]{0,400}(auth|session|token|isAuthenticated)/

    condition:
        $execfile and #auth_check >= 1
}
