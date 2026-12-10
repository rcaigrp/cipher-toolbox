<?php
// Test fixture: MIXED plugin stub — one correct handler and one nopriv handler
// that relies on a different guard. Scanner must still flag the nopriv handler.

function mixedplugin_fake_settings() {
    if ( ! current_user_can( 'manage_options' ) ) { // correct guard
        wp_die( 'forbidden' );
    }
    update_option( 'mixed_fake_setting', 1 );
}
add_action( 'wp_ajax_mixed_fake_settings', 'mixedplugin_fake_settings' );

function mixedplugin_fake_export() {
    check_ajax_referer( 'mixed_export', 'nonce' ); // no capability check on this handler
    // ... export data ...
}
add_action( 'wp_ajax_nopriv_mixed_fake_export', 'mixedplugin_fake_export' );