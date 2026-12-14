<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WP_OAuth_MediaWiki_OAuth_Client {

	public const ACTION_LOGIN    = 'mw_oauth_login';
	public const ACTION_CALLBACK = 'mw_oauth_callback';

	private const STATE_COOKIE = 'wp_oauth_mw_state';
	private const STATE_PREFIX = 'wp_oauth_mw_state_';
	private const STATE_TTL    = 600;

	private WP_OAuth_MediaWiki_Settings $settings;
	private WP_OAuth_MediaWiki_User_Manager $user_manager;

	public function __construct(
		WP_OAuth_MediaWiki_Settings $settings,
		WP_OAuth_MediaWiki_User_Manager $user_manager
	) {
		$this->settings     = $settings;
		$this->user_manager = $user_manager;
	}

	public function register_hooks(): void {
		add_action( 'login_form_' . self::ACTION_LOGIN, array( $this, 'handle_login_request' ) );
		add_action( 'login_form_' . self::ACTION_CALLBACK, array( $this, 'handle_callback_request' ) );
	}

	public function handle_login_request(): void {
		if ( ! $this->settings->is_configured() ) {
			$this->redirect_with_error( 'not_configured' );
		}

		$raw_redirect = isset( $_GET['redirect_to'] ) && is_string( $_GET['redirect_to'] )
			? wp_unslash( $_GET['redirect_to'] )
			: '';
		$redirect_to = '' !== $raw_redirect ? wp_validate_redirect( $raw_redirect, '' ) : '';

		try {
			$state         = bin2hex( random_bytes( 32 ) );
			$binding_token = bin2hex( random_bytes( 32 ) );
			$code_verifier = $this->base64url_encode( random_bytes( 32 ) );
		} catch ( Exception $e ) {
			$this->log_debug( 'Random byte generation failed: ' . $e->getMessage() );
			$this->redirect_with_error( 'oauth_error' );
		}

		$code_challenge = $this->base64url_encode( hash( 'sha256', $code_verifier, true ) );

		$stored = set_transient(
			$this->get_state_transient_key( $state ),
			array(
				'binding_hash'  => hash( 'sha256', $binding_token ),
				'code_verifier' => $code_verifier,
				'redirect_to'   => $redirect_to,
			),
			self::STATE_TTL
		);

		if ( ! $stored ) {
			$this->redirect_with_error( 'oauth_error' );
		}

		$this->set_state_cookie( $binding_token, time() + self::STATE_TTL );

		$params = array(
			'response_type'         => 'code',
			'client_id'             => (string) $this->settings->get( 'client_id' ),
			'redirect_uri'          => $this->settings->get_callback_url(),
			'state'                 => $state,
			'code_challenge'        => $code_challenge,
			'code_challenge_method' => 'S256',
		);

		$scope = trim( (string) $this->settings->get( 'scope' ) );
		if ( '' !== $scope ) {
			$params['scope'] = $scope;
		}

		$authorize_url = $this->get_endpoint_url( '/oauth2/authorize' ) . '?' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );

		wp_redirect( $authorize_url );
		exit;
	}

	public function handle_callback_request(): void {
		$cookie_token = isset( $_COOKIE[ self::STATE_COOKIE ] ) && is_string( $_COOKIE[ self::STATE_COOKIE ] )
			? wp_unslash( $_COOKIE[ self::STATE_COOKIE ] )
			: '';

		$this->clear_state_cookie();

		if ( ! $this->settings->is_configured() ) {
			$this->redirect_with_error( 'not_configured' );
		}

		$state = isset( $_GET['state'] ) && is_string( $_GET['state'] )
			? wp_unslash( $_GET['state'] )
			: '';

		$state_data = null;
		if ( '' !== $state ) {
			$transient_key = $this->get_state_transient_key( $state );
			$state_data    = get_transient( $transient_key );
			delete_transient( $transient_key );
		}

		if ( isset( $_GET['error'] ) && is_string( $_GET['error'] ) ) {
			$oauth_error = sanitize_key( wp_unslash( $_GET['error'] ) );
			$this->redirect_with_error( 'access_denied' === $oauth_error ? 'access_denied' : 'oauth_error' );
		}

		if (
			! is_array( $state_data )
			|| empty( $state_data['binding_hash'] )
			|| empty( $state_data['code_verifier'] )
			|| '' === $cookie_token
			|| ! hash_equals( (string) $state_data['binding_hash'], hash( 'sha256', $cookie_token ) )
		) {
			$this->redirect_with_error( 'invalid_state' );
		}

		$code = isset( $_GET['code'] ) && is_string( $_GET['code'] )
			? trim( wp_unslash( $_GET['code'] ) )
			: '';

		if ( '' === $code ) {
			$this->redirect_with_error( 'missing_code' );
		}

		$access_token = $this->exchange_code_for_token( $code, (string) $state_data['code_verifier'] );
		if ( is_wp_error( $access_token ) ) {
			$this->log_debug( 'Token exchange failed: ' . $access_token->get_error_message() );
			$this->redirect_with_error( 'token_exchange_failed' );
		}

		$profile = $this->fetch_user_profile( $access_token );
		if ( is_wp_error( $profile ) ) {
			$this->log_debug( 'Profile fetch failed: ' . $profile->get_error_message() );
			$this->redirect_with_error( 'profile_fetch_failed' );
		}

		$user = $this->user_manager->find_or_create_user( $profile );
		if ( is_wp_error( $user ) ) {
			$this->log_debug( 'User provisioning failed: ' . $user->get_error_message() );
			$this->redirect_with_error( $user->get_error_code() );
		}

		$this->user_manager->log_in_user( $user );

		$requested_redirect = isset( $state_data['redirect_to'] ) && is_string( $state_data['redirect_to'] )
			? $state_data['redirect_to']
			: '';
		$redirect_to        = '' !== $requested_redirect ? $requested_redirect : admin_url();
		$redirect_to        = apply_filters( 'login_redirect', $redirect_to, $requested_redirect, $user );
		$redirect_to        = wp_validate_redirect( (string) $redirect_to, admin_url() );

		wp_safe_redirect( $redirect_to );
		exit;
	}

	private function exchange_code_for_token( string $code, string $code_verifier ) {
		$body = array(
			'grant_type'    => 'authorization_code',
			'client_id'     => (string) $this->settings->get( 'client_id' ),
			'redirect_uri'  => $this->settings->get_callback_url(),
			'code'          => $code,
			'code_verifier' => $code_verifier,
		);

		$client_secret = (string) $this->settings->get( 'client_secret' );
		if ( '' !== $client_secret ) {
			$body['client_secret'] = $client_secret;
		}

		$response = wp_remote_post(
			$this->get_endpoint_url( '/oauth2/access_token' ),
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'sslverify'   => true,
				'headers'     => array(
					'Accept' => 'application/json',
				),
				'body'        => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$status_code = (int) wp_remote_retrieve_response_code( $response );
		$data        = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( 200 !== $status_code || ! is_array( $data ) || empty( $data['access_token'] ) || ! is_string( $data['access_token'] ) ) {
			return new WP_Error( 'token_exchange_failed', sprintf( 'Unexpected token response (HTTP %d).', $status_code ) );
		}

		return $data['access_token'];
	}

	private function fetch_user_profile( string $access_token ) {
		$response = wp_remote_get(
			$this->get_endpoint_url( '/oauth2/resource/profile' ),
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'sslverify'   => true,
				'headers'     => array(
					'Authorization' => 'Bearer ' . $access_token,
					'Accept'        => 'application/json',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$status_code = (int) wp_remote_retrieve_response_code( $response );
		$data        = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( 200 !== $status_code || ! is_array( $data ) ) {
			return new WP_Error( 'profile_fetch_failed', sprintf( 'Unexpected profile response (HTTP %d).', $status_code ) );
		}

		return $data;
	}

	private function get_endpoint_url( string $path ): string {
		return untrailingslashit( (string) $this->settings->get( 'rest_base_url' ) ) . $path;
	}

	private function get_state_transient_key( string $state ): string {
		return self::STATE_PREFIX . hash( 'sha256', $state );
	}

	private function set_state_cookie( string $value, int $expires ): void {
		$secure = is_ssl() || ( 'https' === wp_parse_url( wp_login_url(), PHP_URL_SCHEME ) );

		setcookie(
			self::STATE_COOKIE,
			$value,
			array(
				'expires'  => $expires,
				'path'     => SITECOOKIEPATH,
				'domain'   => COOKIE_DOMAIN,
				'secure'   => $secure,
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	private function clear_state_cookie(): void {
		$this->set_state_cookie( '', time() - HOUR_IN_SECONDS );
	}

	private function base64url_encode( string $data ): string {
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}

	private function redirect_with_error( string $code ): void {
		$url = add_query_arg(
			'mw_oauth_error',
			sanitize_key( $code ),
			wp_login_url()
		);
		wp_safe_redirect( $url );
		exit;
	}

	private function log_debug( string $message ): void {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			error_log( '[wp-oauth-mediawiki] ' . $message );
		}
	}
}
