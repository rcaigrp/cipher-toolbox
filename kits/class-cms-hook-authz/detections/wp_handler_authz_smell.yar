// YARA: PHP source heuristic for the CMS extension-point authorization class
// (WordPress-style hook/AJAX/REST callbacks without capability checks; nonce-as-authz).
// A hit means "review this handler by hand", not "this is a vulnerability".
// Defensive research / triage use only.

rule Wp_Handler_Without_Capability_Check
{
    meta:
        author = "cipher"
        date = "2026-12-10"
        class = "cms-extension-point-authz"
        description = "wp_ajax_*/wp_ajax_nopriv_*/REST route registration without current_user_can or is_user_logged_in in same file"
    strings:
        $hook1 = "add_action('wp_ajax_"
        $hook2 = "add_action(\"wp_ajax_"
        $hook3 = "add_action( 'wp_ajax_"
        $hook4 = "add_action( \"wp_ajax_"
        $nopriv = "wp_ajax_nopriv_"
        $rest = "register_rest_route"
        $ret_true = "__return_true"
        $cap1 = "current_user_can"
        $cap2 = "is_user_logged_in"
    condition:
        (any of ($hook1, $hook2, $hook3, $hook4, $nopriv, $rest) or $ret_true)
        and not any of ($cap1, $cap2)
}

rule Wp_Nonce_Used_Without_Capability_Check
{
    meta:
        author = "cipher"
        date = "2026-12-10"
        class = "cms-extension-point-authz"
        description = "Nonce verification present but no capability check in same file (nonce-as-authz smell)"
    strings:
        $n1 = "check_ajax_referer"
        $n2 = "wp_verify_nonce"
        $cap1 = "current_user_can"
        $cap2 = "is_user_logged_in"
    condition:
        any of ($n1, $n2) and not any of ($cap1, $cap2)
}