<?php
/**
 * Plugin Name: KaSS Mail pre Claude
 * Description: Sprístupní vybrané Gmail účty (Google Workspace kasspd.sk) ako vlastný konektor (MCP server) pre Claude. Prihlásenie cez WordPress účet, čítanie, hľadanie, koncepty a kalendár.
 * Version:     1.1.0
 * Author:      Tomáš Pekár
 * Requires PHP: 8.1
 * Requires at least: 6.2
 * Text Domain: kass-mail-mcp
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'KMM_VERSION', '1.1.0' );
define( 'KMM_FILE', __FILE__ );
define( 'KMM_DIR', plugin_dir_path( __FILE__ ) );
define( 'KMM_REST_NS', 'kass-mail/v1' );

require_once KMM_DIR . 'includes/class-kmm-crypto.php';
require_once KMM_DIR . 'includes/class-kmm-store.php';
require_once KMM_DIR . 'includes/class-kmm-settings.php';
require_once KMM_DIR . 'includes/class-kmm-google.php';
require_once KMM_DIR . 'includes/class-kmm-oauth-server.php';
require_once KMM_DIR . 'includes/class-kmm-mcp.php';
require_once KMM_DIR . 'includes/class-kmm-admin.php';

register_activation_hook( __FILE__, array( 'KMM_Store', 'install' ) );

add_action( 'plugins_loaded', function () {
	KMM_Store::maybe_upgrade();
	KMM_OAuth_Server::init();
	KMM_MCP::init();
	KMM_Admin::init();
} );

// Denné čistenie expirovaných tokenov.
add_action( 'kmm_cleanup', array( 'KMM_Store', 'cleanup' ) );
register_activation_hook( __FILE__, function () {
	if ( ! wp_next_scheduled( 'kmm_cleanup' ) ) {
		wp_schedule_event( time() + 3600, 'daily', 'kmm_cleanup' );
	}
} );
register_deactivation_hook( __FILE__, function () {
	wp_clear_scheduled_hook( 'kmm_cleanup' );
} );
