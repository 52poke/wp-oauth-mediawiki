# WP OAuth MediaWiki

Minimal WordPress SSO plugin for MediaWiki OAuth 2.0 (`Extension:OAuth`).

## Setup

1. Install and activate this plugin in `wp-content/plugins/wp-oauth-mediawiki`.
2. Open **Settings → MediaWiki OAuth** in WordPress and copy the **Callback URL**.
3. On MediaWiki, register an OAuth 2.0 consumer at `Special:OAuthConsumerRegistration/propose/oauth2`:
   - Set **Callback URL** to the copied WordPress Callback URL.
   - Choose **User identity verification only** (or include private info if you want confirmed email addresses).
4. Enter the **MediaWiki REST URL** (e.g. `https://wiki.example.org/w/rest.php`), **Client ID**, **Client Secret** (optional for public PKCE clients), and **Default Role for New Users** in WordPress settings.

You can optionally define `WP_OAUTH_MEDIAWIKI_CLIENT_SECRET` in `wp-config.php` instead of storing the secret in the database.

## User Matching Behavior

WordPress usernames are case- and accent-insensitive in MySQL, whereas MediaWiki usernames are case- and accent-sensitive after the first character. On each login, the plugin resolves accounts in this order:

1. **MediaWiki `sub` lookup**: Matches an existing WordPress user with `wp_oauth_mediawiki_sub` user meta equal to MediaWiki's `sub`.
2. **Legacy migration**: If no `sub` match exists, checks for an existing WordPress user without `wp_oauth_mediawiki_sub` whose `user_login` is a strict case- and accent-sensitive match (`===`) to MediaWiki's `username`, then stores `sub` on that account.
3. **New user creation**: Creates a new WordPress user with the configured default role and stores `sub`. If the username collides case- or accent-insensitively with an existing WordPress user, appends `_{sub}` (and a numeric suffix if needed) to `user_login` while keeping the MediaWiki username as `display_name`.

## Shortcode

Use `[mw_oauth_login]` to render a login link outside `wp-login.php`. Optional attributes: `label`, `redirect_to`, `class`.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
