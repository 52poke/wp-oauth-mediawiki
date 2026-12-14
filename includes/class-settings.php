<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WP_OAuth_MediaWiki_Settings {

	public const OPTION_NAME = 'wp_oauth_mediawiki_settings';
	public const PAGE_SLUG   = 'wp-oauth-mediawiki';

	public function register_hooks(): void {
		add_action( 'admin_menu', array( $this, 'add_settings_page' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_filter(
			'plugin_action_links_' . plugin_basename( WP_OAUTH_MEDIAWIKI_FILE ),
			array( $this, 'add_plugin_action_links' )
		);

		add_action( 'show_user_profile', array( $this, 'render_user_profile_field' ) );
		add_action( 'edit_user_profile', array( $this, 'render_user_profile_field' ) );
		add_action( 'personal_options_update', array( $this, 'handle_user_profile_update' ) );
		add_action( 'edit_user_profile_update', array( $this, 'handle_user_profile_update' ) );
	}

	public function get_all(): array {
		$defaults = array(
			'rest_base_url'      => '',
			'client_id'          => '',
			'client_secret'      => '',
			'scope'              => '',
			'default_role'       => $this->get_fallback_default_role(),
			'allow_registration' => true,
			'button_label'       => __( 'Log in with MediaWiki', 'wp-oauth-mediawiki' ),
		);

		$stored = get_option( self::OPTION_NAME, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		$settings = wp_parse_args( $stored, $defaults );

		if ( defined( 'WP_OAUTH_MEDIAWIKI_CLIENT_SECRET' ) && is_string( WP_OAUTH_MEDIAWIKI_CLIENT_SECRET ) && '' !== WP_OAUTH_MEDIAWIKI_CLIENT_SECRET ) {
			$settings['client_secret'] = WP_OAUTH_MEDIAWIKI_CLIENT_SECRET;
		}

		return $settings;
	}

	public function get( string $key, $default = '' ) {
		$settings = $this->get_all();
		return array_key_exists( $key, $settings ) ? $settings[ $key ] : $default;
	}

	public function is_configured(): bool {
		$rest_base_url = $this->get( 'rest_base_url' );
		$client_id     = $this->get( 'client_id' );

		return '' !== $rest_base_url && '' !== $client_id;
	}

	public function get_callback_url(): string {
		return add_query_arg(
			'action',
			WP_OAuth_MediaWiki_OAuth_Client::ACTION_CALLBACK,
			wp_login_url()
		);
	}

	public function get_login_url( string $redirect_to = '' ): string {
		$args = array(
			'action' => WP_OAuth_MediaWiki_OAuth_Client::ACTION_LOGIN,
		);

		if ( '' !== $redirect_to ) {
			$args['redirect_to'] = $redirect_to;
		}

		return add_query_arg( $args, wp_login_url() );
	}

	public function add_settings_page(): void {
		add_options_page(
			__( 'MediaWiki OAuth', 'wp-oauth-mediawiki' ),
			__( 'MediaWiki OAuth', 'wp-oauth-mediawiki' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_settings_page' )
		);
	}

	public function add_plugin_action_links( array $links ): array {
		$url = admin_url( 'options-general.php?page=' . self::PAGE_SLUG );
		array_unshift(
			$links,
			sprintf(
				'<a href="%s">%s</a>',
				esc_url( $url ),
				esc_html__( 'Settings', 'wp-oauth-mediawiki' )
			)
		);
		return $links;
	}

	public function register_settings(): void {
		register_setting(
			self::PAGE_SLUG,
			self::OPTION_NAME,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize_settings' ),
				'default'           => array(),
			)
		);

		add_settings_section(
			'wp_oauth_mediawiki_oauth',
			__( 'MediaWiki OAuth 2.0', 'wp-oauth-mediawiki' ),
			'__return_empty_string',
			self::PAGE_SLUG
		);

		add_settings_field(
			'callback_url',
			__( 'Callback URL', 'wp-oauth-mediawiki' ),
			array( $this, 'render_callback_url_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_oauth'
		);

		add_settings_field(
			'rest_base_url',
			__( 'MediaWiki REST URL', 'wp-oauth-mediawiki' ),
			array( $this, 'render_text_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_oauth',
			array(
				'key'         => 'rest_base_url',
				'type'        => 'url',
				'placeholder' => 'https://wiki.example.org/w/rest.php',
			)
		);

		add_settings_field(
			'client_id',
			__( 'Client ID', 'wp-oauth-mediawiki' ),
			array( $this, 'render_text_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_oauth',
			array(
				'key' => 'client_id',
			)
		);

		add_settings_field(
			'client_secret',
			__( 'Client Secret', 'wp-oauth-mediawiki' ),
			array( $this, 'render_secret_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_oauth'
		);

		add_settings_field(
			'scope',
			__( 'Scope', 'wp-oauth-mediawiki' ),
			array( $this, 'render_text_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_oauth',
			array(
				'key'         => 'scope',
				'placeholder' => __( 'Optional (uses consumer grants if empty)', 'wp-oauth-mediawiki' ),
			)
		);

		add_settings_section(
			'wp_oauth_mediawiki_users',
			__( 'Users & Login', 'wp-oauth-mediawiki' ),
			'__return_empty_string',
			self::PAGE_SLUG
		);

		add_settings_field(
			'default_role',
			__( 'Default Role for New Users', 'wp-oauth-mediawiki' ),
			array( $this, 'render_role_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_users'
		);

		add_settings_field(
			'allow_registration',
			__( 'Auto-create Users', 'wp-oauth-mediawiki' ),
			array( $this, 'render_checkbox_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_users',
			array(
				'key'   => 'allow_registration',
				'label' => __( 'Create a WordPress account on first MediaWiki login', 'wp-oauth-mediawiki' ),
			)
		);

		add_settings_field(
			'button_label',
			__( 'Login Button Text', 'wp-oauth-mediawiki' ),
			array( $this, 'render_text_field' ),
			self::PAGE_SLUG,
			'wp_oauth_mediawiki_users',
			array(
				'key'         => 'button_label',
				'placeholder' => __( 'Log in with MediaWiki', 'wp-oauth-mediawiki' ),
			)
		);
	}

	public function sanitize_settings( $input ): array {
		if ( ! current_user_can( 'manage_options' ) ) {
			return $this->get_all();
		}

		$input    = is_array( $input ) ? $input : array();
		$existing = get_option( self::OPTION_NAME, array() );
		if ( ! is_array( $existing ) ) {
			$existing = array();
		}

		$rest_base_url = isset( $input['rest_base_url'] ) ? trim( (string) $input['rest_base_url'] ) : '';
		$rest_base_url = untrailingslashit( esc_url_raw( $rest_base_url, array( 'https', 'http' ) ) );
		$parsed_url    = '' !== $rest_base_url ? wp_parse_url( $rest_base_url ) : null;
		if ( '' !== $rest_base_url && ( ! is_array( $parsed_url ) || empty( $parsed_url['scheme'] ) || empty( $parsed_url['host'] ) || ! in_array( $parsed_url['scheme'], array( 'https', 'http' ), true ) ) ) {
			add_settings_error(
				self::OPTION_NAME,
				'invalid_rest_base_url',
				__( 'MediaWiki REST URL must be a valid HTTP(S) URL.', 'wp-oauth-mediawiki' )
			);
			$rest_base_url = isset( $existing['rest_base_url'] ) ? (string) $existing['rest_base_url'] : '';
		}

		$client_id = isset( $input['client_id'] ) ? sanitize_text_field( (string) $input['client_id'] ) : '';

		if ( ! empty( $input['clear_client_secret'] ) ) {
			$client_secret = '';
		} elseif ( isset( $input['client_secret'] ) && '' !== trim( (string) $input['client_secret'] ) ) {
			$client_secret = trim( (string) $input['client_secret'] );
		} else {
			$client_secret = isset( $existing['client_secret'] ) ? (string) $existing['client_secret'] : '';
		}

		$scope = isset( $input['scope'] ) ? sanitize_text_field( (string) $input['scope'] ) : '';

		$default_role = isset( $input['default_role'] ) ? sanitize_key( (string) $input['default_role'] ) : '';
		if ( ! wp_roles()->is_role( $default_role ) ) {
			$default_role = $this->get_fallback_default_role();
		}

		$allow_registration = ! empty( $input['allow_registration'] );

		$button_label = isset( $input['button_label'] ) ? sanitize_text_field( (string) $input['button_label'] ) : '';
		if ( '' === $button_label ) {
			$button_label = __( 'Log in with MediaWiki', 'wp-oauth-mediawiki' );
		}

		return array(
			'rest_base_url'      => $rest_base_url,
			'client_id'          => $client_id,
			'client_secret'      => $client_secret,
			'scope'              => $scope,
			'default_role'       => $default_role,
			'allow_registration' => $allow_registration,
			'button_label'       => $button_label,
		);
	}

	public function render_settings_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'MediaWiki OAuth Settings', 'wp-oauth-mediawiki' ); ?></h1>
			<form method="post" action="options.php">
				<?php
				settings_fields( self::PAGE_SLUG );
				do_settings_sections( self::PAGE_SLUG );
				submit_button();
				?>
			</form>
		</div>
		<?php
	}

	public function render_callback_url_field(): void {
		printf(
			'<input type="text" class="regular-text code" value="%s" readonly onclick="this.select();" />',
			esc_attr( $this->get_callback_url() )
		);
	}

	public function render_text_field( array $args ): void {
		$key         = $args['key'];
		$type        = $args['type'] ?? 'text';
		$placeholder = $args['placeholder'] ?? '';
		$value       = (string) $this->get( $key, '' );

		printf(
			'<input type="%s" id="wp_oauth_mw_%s" name="%s[%s]" value="%s" placeholder="%s" class="regular-text" autocomplete="off" />',
			esc_attr( $type ),
			esc_attr( $key ),
			esc_attr( self::OPTION_NAME ),
			esc_attr( $key ),
			esc_attr( $value ),
			esc_attr( $placeholder )
		);
	}

	public function render_secret_field(): void {
		$defined_in_config = defined( 'WP_OAUTH_MEDIAWIKI_CLIENT_SECRET' ) && is_string( WP_OAUTH_MEDIAWIKI_CLIENT_SECRET ) && '' !== WP_OAUTH_MEDIAWIKI_CLIENT_SECRET;
		if ( $defined_in_config ) {
			echo '<code>WP_OAUTH_MEDIAWIKI_CLIENT_SECRET</code>';
			return;
		}

		$stored      = get_option( self::OPTION_NAME, array() );
		$has_secret  = is_array( $stored ) && ! empty( $stored['client_secret'] );
		$placeholder = $has_secret
			? __( 'Stored (leave blank to keep)', 'wp-oauth-mediawiki' )
			: __( 'Optional for public PKCE clients', 'wp-oauth-mediawiki' );

		printf(
			'<input type="password" id="wp_oauth_mw_client_secret" name="%s[client_secret]" value="" placeholder="%s" class="regular-text" autocomplete="new-password" />',
			esc_attr( self::OPTION_NAME ),
			esc_attr( $placeholder )
		);

		if ( $has_secret ) {
			printf(
				'<p><label><input type="checkbox" name="%s[clear_client_secret]" value="1" /> %s</label></p>',
				esc_attr( self::OPTION_NAME ),
				esc_html__( 'Clear stored secret', 'wp-oauth-mediawiki' )
			);
		}
	}

	public function render_role_field(): void {
		$current = (string) $this->get( 'default_role', $this->get_fallback_default_role() );
		$roles   = wp_roles()->get_names();

		printf(
			'<select id="wp_oauth_mw_default_role" name="%s[default_role]">',
			esc_attr( self::OPTION_NAME )
		);
		foreach ( $roles as $role_slug => $role_name ) {
			printf(
				'<option value="%s"%s>%s</option>',
				esc_attr( $role_slug ),
				selected( $current, $role_slug, false ),
				esc_html( translate_user_role( $role_name ) )
			);
		}
		echo '</select>';
	}

	public function render_checkbox_field( array $args ): void {
		$key     = $args['key'];
		$label   = $args['label'] ?? '';
		$checked = (bool) $this->get( $key, false );

		printf(
			'<label><input type="checkbox" id="wp_oauth_mw_%s" name="%s[%s]" value="1"%s /> %s</label>',
			esc_attr( $key ),
			esc_attr( self::OPTION_NAME ),
			esc_attr( $key ),
			checked( $checked, true, false ),
			esc_html( $label )
		);
	}

	public function render_user_profile_field( WP_User $user ): void {
		if ( ! current_user_can( 'edit_users' ) ) {
			return;
		}

		$sub = (string) get_user_meta( $user->ID, WP_OAuth_MediaWiki_User_Manager::META_SUB, true );
		?>
		<h2><?php esc_html_e( 'MediaWiki OAuth', 'wp-oauth-mediawiki' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th><?php esc_html_e( 'MediaWiki User ID (sub)', 'wp-oauth-mediawiki' ); ?></th>
				<td>
					<?php if ( '' !== $sub ) : ?>
						<code><?php echo esc_html( $sub ); ?></code>
						<?php wp_nonce_field( 'wp_oauth_mw_unlink_' . $user->ID, 'wp_oauth_mw_unlink_nonce' ); ?>
						<p>
							<label>
								<input type="checkbox" name="wp_oauth_mw_unlink" value="1" />
								<?php esc_html_e( 'Unlink MediaWiki account', 'wp-oauth-mediawiki' ); ?>
							</label>
						</p>
					<?php else : ?>
						<span>&mdash;</span>
					<?php endif; ?>
				</td>
			</tr>
		</table>
		<?php
	}

	public function handle_user_profile_update( int $user_id ): void {
		if ( ! current_user_can( 'edit_users' ) ) {
			return;
		}

		if ( empty( $_POST['wp_oauth_mw_unlink'] ) ) {
			return;
		}

		$nonce = isset( $_POST['wp_oauth_mw_unlink_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['wp_oauth_mw_unlink_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'wp_oauth_mw_unlink_' . $user_id ) ) {
			return;
		}

		delete_user_meta( $user_id, WP_OAuth_MediaWiki_User_Manager::META_SUB );
	}

	private function get_fallback_default_role(): string {
		$wp_default = (string) get_option( 'default_role', 'subscriber' );
		if ( wp_roles()->is_role( $wp_default ) ) {
			return $wp_default;
		}
		return 'subscriber';
	}
}
