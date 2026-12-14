<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WP_OAuth_MediaWiki_User_Manager {

	public const META_SUB = 'wp_oauth_mediawiki_sub';

	private const MAX_LOGIN_LENGTH    = 60;
	private const MAX_NICENAME_LENGTH = 50;

	private WP_OAuth_MediaWiki_Settings $settings;

	public function __construct( WP_OAuth_MediaWiki_Settings $settings ) {
		$this->settings = $settings;
	}

	/**
	 * @param array $profile MediaWiki /oauth2/resource/profile payload.
	 * @return WP_User|WP_Error
	 */
	public function find_or_create_user( array $profile ) {
		$sub = isset( $profile['sub'] ) && ( is_string( $profile['sub'] ) || is_int( $profile['sub'] ) )
			? trim( (string) $profile['sub'] )
			: '';

		$mw_username = isset( $profile['username'] ) && is_string( $profile['username'] )
			? trim( $profile['username'] )
			: '';

		if ( '' === $sub || '0' === $sub || '' === $mw_username ) {
			return new WP_Error( 'invalid_profile', 'MediaWiki profile is missing a valid sub or username.' );
		}

		$user = $this->find_user_by_sub( $sub );
		if ( is_wp_error( $user ) || $user instanceof WP_User ) {
			return $user;
		}

		$legacy_user = $this->find_and_link_legacy_user( $sub, $mw_username );
		if ( $legacy_user instanceof WP_User ) {
			return $legacy_user;
		}

		if ( ! $this->settings->get( 'allow_registration', true ) ) {
			return new WP_Error( 'registration_disabled', 'New user registration via MediaWiki OAuth is disabled.' );
		}

		$email = $this->extract_confirmed_email( $profile );

		return $this->create_user( $sub, $mw_username, $email );
	}

	public function log_in_user( WP_User $user ): void {
		wp_set_current_user( $user->ID, $user->user_login );
		wp_set_auth_cookie( $user->ID, false, is_ssl() );
		do_action( 'wp_login', $user->user_login, $user );
	}

	/**
	 * @return WP_User|WP_Error|null
	 */
	private function find_user_by_sub( string $sub ) {
		$users = get_users(
			array(
				'meta_key'   => self::META_SUB,
				'meta_value' => $sub,
				'number'     => 2,
			)
		);

		$exact_matches = array();
		foreach ( $users as $user ) {
			if ( (string) get_user_meta( $user->ID, self::META_SUB, true ) === $sub ) {
				$exact_matches[] = $user;
			}
		}

		if ( count( $exact_matches ) > 1 ) {
			return new WP_Error( 'duplicate_sub', 'Multiple WordPress users are linked to the same MediaWiki sub.' );
		}

		return 1 === count( $exact_matches ) ? $exact_matches[0] : null;
	}

	private function find_and_link_legacy_user( string $sub, string $mw_username ): ?WP_User {
		global $wpdb;

		// Query with the indexed column, then require a byte-exact match in PHP so MySQL's
		// case- and accent-insensitive collation cannot cross-match distinct MediaWiki users.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ID, user_login FROM {$wpdb->users} WHERE user_login = %s",
				$mw_username
			)
		);

		if ( empty( $rows ) ) {
			return null;
		}

		foreach ( $rows as $row ) {
			if ( (string) $row->user_login !== $mw_username ) {
				continue;
			}

			$user_id      = (int) $row->ID;
			$existing_sub = (string) get_user_meta( $user_id, self::META_SUB, true );
			if ( '' !== $existing_sub ) {
				continue;
			}

			$added = add_user_meta( $user_id, self::META_SUB, $sub, true );
			if ( ! $added && (string) get_user_meta( $user_id, self::META_SUB, true ) !== $sub ) {
				continue;
			}

			$user = get_user_by( 'id', $user_id );
			if ( $user instanceof WP_User ) {
				return $user;
			}
		}

		return null;
	}

	/**
	 * @return WP_User|WP_Error
	 */
	private function create_user( string $sub, string $mw_username, string $email ) {
		$user_login = $this->resolve_unique_login( $mw_username, $sub );
		if ( is_wp_error( $user_login ) ) {
			return $user_login;
		}

		$safe_sub = preg_replace( '/[^a-zA-Z0-9_-]/', '', $sub );
		if ( ! is_string( $safe_sub ) || '' === $safe_sub ) {
			$safe_sub = substr( hash( 'sha256', $sub ), 0, 16 );
		}

		if ( '' !== $email && email_exists( $email ) ) {
			$email = '';
		}

		$role = (string) $this->settings->get( 'default_role', 'subscriber' );
		if ( ! wp_roles()->is_role( $role ) ) {
			$role = 'subscriber';
		}

		$userdata = array(
			'user_login'   => $user_login,
			'user_pass'    => wp_generate_password( 32, true, true ),
			'user_email'   => $email,
			'display_name' => $mw_username,
			'nickname'     => $mw_username,
			'role'         => $role,
		);

		$default_nicename = sanitize_title( mb_substr( $user_login, 0, self::MAX_NICENAME_LENGTH, 'UTF-8' ) );
		if ( '' === $default_nicename || mb_strlen( $default_nicename, 'UTF-8' ) > self::MAX_NICENAME_LENGTH ) {
			$fallback_nicename = 'mw-' . $safe_sub;
			if ( mb_strlen( $fallback_nicename, 'UTF-8' ) > self::MAX_NICENAME_LENGTH ) {
				$fallback_nicename = 'mw-' . substr( hash( 'sha256', $sub ), 0, 16 );
			}
			$userdata['user_nicename'] = $fallback_nicename;
		}

		$user_id = wp_insert_user( $userdata );

		if ( is_wp_error( $user_id ) ) {
			return new WP_Error( 'user_creation_failed', $user_id->get_error_message() );
		}

		add_user_meta( (int) $user_id, self::META_SUB, $sub, true );

		$user = get_user_by( 'id', (int) $user_id );
		if ( ! $user instanceof WP_User ) {
			return new WP_Error( 'user_creation_failed', 'Created user could not be loaded.' );
		}

		return $user;
	}

	/**
	 * @return string|WP_Error
	 */
	private function resolve_unique_login( string $mw_username, string $sub ) {
		$safe_sub = preg_replace( '/[^a-zA-Z0-9_-]/', '', $sub );
		if ( ! is_string( $safe_sub ) || '' === $safe_sub ) {
			$safe_sub = substr( hash( 'sha256', $sub ), 0, 16 );
		}

		$base = sanitize_user( $mw_username, true );
		$base = (string) apply_filters( 'pre_user_login', $base );
		$base = trim( $base );

		$used_fallback_base = false;
		if ( '' === $base ) {
			$base               = 'mw_' . $safe_sub;
			$used_fallback_base = true;
		}

		$base = rtrim( mb_substr( $base, 0, self::MAX_LOGIN_LENGTH, 'UTF-8' ) );
		if ( '' === $base ) {
			$base               = 'mw_' . substr( hash( 'sha256', $sub ), 0, 16 );
			$used_fallback_base = true;
		}

		if ( ! $this->is_login_unavailable( $base ) ) {
			return $base;
		}

		if ( ! $used_fallback_base ) {
			$candidate = $this->build_suffixed_login( $base, '_' . $safe_sub );
			if ( ! $this->is_login_unavailable( $candidate ) ) {
				return $candidate;
			}
		}

		$suffix_prefix = $used_fallback_base ? '_' : '_' . $safe_sub . '_';
		for ( $counter = 2; $counter <= 1000; $counter++ ) {
			$candidate = $this->build_suffixed_login( $base, $suffix_prefix . $counter );
			if ( ! $this->is_login_unavailable( $candidate ) ) {
				return $candidate;
			}
		}

		return new WP_Error( 'user_creation_failed', 'Unable to generate a unique WordPress username.' );
	}

	private function build_suffixed_login( string $base, string $suffix ): string {
		$suffix_len = mb_strlen( $suffix, 'UTF-8' );
		$max_base   = self::MAX_LOGIN_LENGTH - $suffix_len;

		if ( $max_base <= 0 ) {
			return 'mw_' . substr( hash( 'sha256', $base . $suffix ), 0, 16 );
		}

		$prefix = rtrim( mb_substr( $base, 0, $max_base, 'UTF-8' ) );
		if ( '' === $prefix ) {
			$prefix = 'mw';
		}

		return $prefix . $suffix;
	}

	private function is_login_unavailable( string $login ): bool {
		if ( '' === $login || mb_strlen( $login, 'UTF-8' ) > self::MAX_LOGIN_LENGTH ) {
			return true;
		}

		if ( username_exists( $login ) ) {
			return true;
		}

		$illegal_logins = (array) apply_filters( 'illegal_user_logins', array() );
		$lower_illegal  = array_map( 'strtolower', array_filter( $illegal_logins, 'is_string' ) );

		return in_array( strtolower( $login ), $lower_illegal, true );
	}

	private function extract_confirmed_email( array $profile ): string {
		$is_confirmed = ! empty( $profile['confirmed_email'] ) || ! empty( $profile['email_verified'] );
		if ( ! $is_confirmed ) {
			return '';
		}

		$email = isset( $profile['email'] ) && is_string( $profile['email'] )
			? sanitize_email( $profile['email'] )
			: '';

		return ( '' !== $email && is_email( $email ) ) ? $email : '';
	}
}
