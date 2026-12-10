<?php
// Test fixture: VULNERABLE plugin stub (fake data, defensive testing only).
// Pattern mirrors CVE-2026-131840: a nopriv AJAX handler protected by a nonce
// that any anonymous visitor can obtain (public registration form), no capability check.

function profilepress_fake_delete_avatars() {
    check_ajax_referer( 'pp_registration', 'nonce' ); // nonce only, no capability check
    // ... destructive action: delete attachment site-wide ...
    wp_delete_attachment( get_the_ID(), true );
}
add_action( 'wp_ajax_nopriv_pp_delete_avatars', 'profilepress_fake_delete_avatars' );