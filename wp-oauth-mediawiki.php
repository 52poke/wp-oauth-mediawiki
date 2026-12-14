<?php
/**
 * Plugin Name: WP OAuth MediaWiki
 * Plugin URI: https://github.com/52poke/wp-oauth-mediawiki
 * Description: Simple, secure SSO login for WordPress using MediaWiki OAuth 2.0.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: mudkipme
 * Author URI: https://github.com/mudkipme
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: wp-oauth-mediawiki
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'WP_OAUTH_MEDIAWIKI_VERSION', '1.0.0' );
define( 'WP_OAUTH_MEDIAWIKI_DIR', plugin_dir_path( __FILE__ ) );
define( 'WP_OAUTH_MEDIAWIKI_FILE', __FILE__ );

require_once WP_OAUTH_MEDIAWIKI_DIR . 'includes/class-settings.php';
require_once WP_OAUTH_MEDIAWIKI_DIR . 'includes/class-user-manager.php';
require_once WP_OAUTH_MEDIAWIKI_DIR . 'includes/class-oauth-client.php';
require_once WP_OAUTH_MEDIAWIKI_DIR . 'includes/class-login-ui.php';

add_action(
	'plugins_loaded',
	static function () {
		$settings     = new WP_OAuth_MediaWiki_Settings();
		$user_manager = new WP_OAuth_MediaWiki_User_Manager( $settings );
		$oauth_client = new WP_OAuth_MediaWiki_OAuth_Client( $settings, $user_manager );
		$login_ui     = new WP_OAuth_MediaWiki_Login_UI( $settings );

		$settings->register_hooks();
		$oauth_client->register_hooks();
		$login_ui->register_hooks();
	}
);
