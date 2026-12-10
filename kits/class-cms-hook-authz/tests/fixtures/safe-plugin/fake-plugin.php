<?php
// Test fixture: SAFE plugin stub — every handler has a capability check.

function safeplugin_fake_delete_item() {
    check_ajax_referer( 'safe_action', 'nonce' );
    if ( ! current_user_can( 'delete_posts' ) ) {
        wp_die( 'forbidden', 403 );
    }
    // ... action ...
}
add_action( 'wp_ajax_safe_delete_item', 'safeplugin_fake_delete_item' );

function safeplugin_fake_route() {
    return rest_ensure_response( array( 'ok' => true ) );
}
register_rest_route( 'safeplugin/v1', '/ping', array(
    'methods'           => 'GET',
    'callback'          => 'safeplugin_fake_route',
    'permission_callback' => function () {
        return current_user_can( 'read' );
    },
) );