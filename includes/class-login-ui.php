<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WP_OAuth_MediaWiki_Login_UI {

	private WP_OAuth_MediaWiki_Settings $settings;

	public function __construct( WP_OAuth_MediaWiki_Settings $settings ) {
		$this->settings = $settings;
	}

	public function register_hooks(): void {
		add_action( 'login_form', array( $this, 'render_login_button' ) );
		add_action( 'login_head', array( $this, 'render_login_styles' ) );
		add_filter( 'wp_login_errors', array( $this, 'add_login_error_message' ) );
		add_shortcode( 'mw_oauth_login', array( $this, 'render_shortcode' ) );
	}

	public function render_login_button(): void {
		if ( ! $this->settings->is_configured() ) {
			return;
		}

		$redirect_to = isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] )
			? wp_validate_redirect( wp_unslash( $_REQUEST['redirect_to'] ), '' )
			: '';

		$login_url = $this->settings->get_login_url( $redirect_to );
		$label     = (string) $this->settings->get( 'button_label', __( 'Log in with MediaWiki', 'wp-oauth-mediawiki' ) );
		?>
		<div class="wp-oauth-mw-login">
			<a class="button button-secondary button-large wp-oauth-mw-button" href="<?php echo esc_url( $login_url ); ?>">
				<?php echo esc_html( $label ); ?>
			</a>
		</div>
		<?php
	}

	public function render_login_styles(): void {
		if ( ! $this->settings->is_configured() ) {
			return;
		}
		?>
		<style>
			.wp-oauth-mw-login {
				clear: both;
				padding-top: 16px;
				margin-top: 16px;
				border-top: 1px solid #dcdcde;
				text-align: center;
			}
			.wp-oauth-mw-button {
				width: 100%;
				text-align: center;
				box-sizing: border-box;
			}
		</style>
		<?php
	}

	public function add_login_error_message( WP_Error $errors ): WP_Error {
		if ( empty( $_GET['mw_oauth_error'] ) || ! is_string( $_GET['mw_oauth_error'] ) ) {
			return $errors;
		}

		$code     = sanitize_key( wp_unslash( $_GET['mw_oauth_error'] ) );
		$messages = array(
			'not_configured'        => __( 'MediaWiki OAuth is not configured yet.', 'wp-oauth-mediawiki' ),
			'access_denied'         => __( 'MediaWiki authorization was cancelled.', 'wp-oauth-mediawiki' ),
			'invalid_state'         => __( 'Login session expired or could not be verified. Please try again.', 'wp-oauth-mediawiki' ),
			'missing_code'          => __( 'MediaWiki did not return an authorization code.', 'wp-oauth-mediawiki' ),
			'token_exchange_failed' => __( 'Could not complete authentication with MediaWiki.', 'wp-oauth-mediawiki' ),
			'profile_fetch_failed'  => __( 'Could not retrieve your MediaWiki profile.', 'wp-oauth-mediawiki' ),
			'invalid_profile'       => __( 'Your MediaWiki account profile could not be verified.', 'wp-oauth-mediawiki' ),
			'registration_disabled' => __( 'New account creation via MediaWiki is disabled.', 'wp-oauth-mediawiki' ),
			'duplicate_sub'         => __( 'Account conflict detected. Please contact a site administrator.', 'wp-oauth-mediawiki' ),
			'user_creation_failed'  => __( 'Could not create your WordPress account.', 'wp-oauth-mediawiki' ),
			'oauth_error'           => __( 'MediaWiki login failed. Please try again.', 'wp-oauth-mediawiki' ),
		);

		$message = $messages[ $code ] ?? $messages['oauth_error'];
		$errors->add( 'wp_oauth_mediawiki_' . $code, $message );

		return $errors;
	}

	public function render_shortcode( $atts ): string {
		if ( ! $this->settings->is_configured() || is_user_logged_in() ) {
			return '';
		}

		$atts = shortcode_atts(
			array(
				'label'       => (string) $this->settings->get( 'button_label', __( 'Log in with MediaWiki', 'wp-oauth-mediawiki' ) ),
				'redirect_to' => '',
				'class'       => 'wp-oauth-mw-shortcode-button',
			),
			$atts,
			'mw_oauth_login'
		);

		$redirect_to = '' !== $atts['redirect_to']
			? wp_validate_redirect( (string) $atts['redirect_to'], '' )
			: '';

		$classes = implode(
			' ',
			array_map( 'sanitize_html_class', preg_split( '/\s+/', trim( (string) $atts['class'] ) ) )
		);

		return sprintf(
			'<a class="%s" href="%s">%s</a>',
			esc_attr( $classes ),
			esc_url( $this->settings->get_login_url( $redirect_to ) ),
			esc_html( (string) $atts['label'] )
		);
	}
}
