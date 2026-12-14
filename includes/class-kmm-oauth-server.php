<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * OAuth 2.1 autorizačný server pre Claude (vlastný konektor).
 *
 * - /.well-known/oauth-protected-resource       metadata chráneného zdroja (MCP endpoint)
 * - /.well-known/oauth-authorization-server     metadata autorizačného servera
 * - /kmm-oauth/register                         dynamická registrácia klienta (RFC 7591)
 * - /kmm-oauth/authorize                        prihlásenie WordPress účtom + súhlas
 * - /kmm-oauth/token                            výmena kódu (PKCE S256) a obnova tokenu
 * - /kmm-oauth/google-callback                  návrat z prihlásenia Google (pripájanie Gmail účtov)
 */
class KMM_OAuth_Server {

	const ACCESS_TTL  = 3600;            // 1 hodina
	const REFRESH_TTL = 90 * DAY_IN_SECONDS;
	const CODE_TTL    = 600;             // 10 minút
	const SCOPE       = 'mail';

	public static function init(): void {
		add_action( 'init', array( __CLASS__, 'route' ), 0 ); // pred inými OAuth pluginmi (KaSS – pracovný priestor má 1)
	}

	/* ------------------------------------------------------------------ */
	/* Smerovanie                                                         */
	/* ------------------------------------------------------------------ */

	private static function request_path(): string {
		$path = (string) wp_parse_url( $_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH );
		$home = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home = rtrim( $home, '/' );
		if ( '' !== $home && strpos( $path, $home ) === 0 ) {
			$path = substr( $path, strlen( $home ) );
		}
		return '/' . ltrim( $path, '/' );
	}

	public static function route(): void {
		$path = rtrim( self::request_path(), '/' );

		// Iba vlastné adresy – koreňové /.well-known/… môžu patriť inému pluginu (napr. KaSS – pracovný priestor).
		if ( preg_match( '#^(/kmm-oauth/\.well-known/oauth-protected-resource|/\.well-known/oauth-protected-resource/wp-json/kass-mail/v1/mcp)$#', $path ) ) {
			self::no_cache();
			self::protected_resource_metadata();
		}
		if ( preg_match( '#^(/kmm-oauth/\.well-known/(oauth-authorization-server|openid-configuration)|/\.well-known/(oauth-authorization-server|openid-configuration)/kmm-oauth)$#', $path ) ) {
			self::no_cache();
			self::authorization_server_metadata();
		}
		if ( strpos( $path, '/kmm-oauth/' ) === 0 ) {
			self::no_cache();
		}

		switch ( $path ) {
			case '/kmm-oauth/register':
				self::register();
				break;
			case '/kmm-oauth/authorize':
				self::authorize();
				break;
			case '/kmm-oauth/token':
				self::token();
				break;
			case '/kmm-oauth/google-callback':
				KMM_Google::handle_callback();
				break;
		}
	}

	/* ------------------------------------------------------------------ */
	/* Pomocné                                                            */
	/* ------------------------------------------------------------------ */

	private static function no_cache(): void {
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true );
		}
	}

	public static function json( $data, int $status = 200, array $headers = array() ): void {
		status_header( $status );
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Access-Control-Allow-Origin: *' );
		header( 'Access-Control-Allow-Headers: Authorization, Content-Type, Mcp-Protocol-Version' );
		foreach ( $headers as $h ) {
			header( $h );
		}
		echo wp_json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		exit;
	}

	private static function oauth_error( string $error, string $desc, int $status = 400 ): void {
		self::json( array( 'error' => $error, 'error_description' => $desc ), $status );
	}

	private static function handle_preflight(): void {
		if ( 'OPTIONS' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			self::json( new stdClass(), 204 );
		}
	}

	private static function endpoint( string $name ): string {
		return home_url( '/kmm-oauth/' . $name );
	}

	/** Povolené cieľové adresy pre návrat z autorizácie (iba Claude a lokálny vývoj). */
	public static function redirect_uri_allowed( string $uri ): bool {
		$parts = wp_parse_url( $uri );
		if ( empty( $parts['scheme'] ) || empty( $parts['host'] ) || ! empty( $parts['fragment'] ) ) {
			return false;
		}
		$host  = strtolower( $parts['host'] );
		$local = in_array( $host, array( 'localhost', '127.0.0.1' ), true );
		if ( 'https' !== $parts['scheme'] && ! ( $local && 'http' === $parts['scheme'] ) ) {
			return false;
		}
		$allowed = apply_filters( 'kmm_allowed_redirect_hosts', array( 'claude.ai', 'claude.com', 'localhost', '127.0.0.1' ) );
		return in_array( $host, $allowed, true );
	}

	/* ------------------------------------------------------------------ */
	/* Metadata                                                           */
	/* ------------------------------------------------------------------ */

	private static function protected_resource_metadata(): void {
		self::handle_preflight();
		self::json(
			array(
				'resource'                 => KMM_Settings::mcp_url(),
				'authorization_servers'    => array( KMM_Settings::issuer() ),
				'bearer_methods_supported' => array( 'header' ),
				'scopes_supported'         => array( self::SCOPE ),
				'resource_name'            => 'KaSS Mail',
			)
		);
	}

	private static function authorization_server_metadata(): void {
		self::handle_preflight();
		self::json(
			array(
				'issuer'                                => KMM_Settings::issuer(),
				'authorization_endpoint'                => self::endpoint( 'authorize' ),
				'token_endpoint'                        => self::endpoint( 'token' ),
				'registration_endpoint'                 => self::endpoint( 'register' ),
				'response_types_supported'              => array( 'code' ),
				'grant_types_supported'                 => array( 'authorization_code', 'refresh_token' ),
				'code_challenge_methods_supported'      => array( 'S256' ),
				'token_endpoint_auth_methods_supported' => array( 'none' ),
				'scopes_supported'                      => array( self::SCOPE ),
			)
		);
	}

	/* ------------------------------------------------------------------ */
	/* Dynamická registrácia klienta                                      */
	/* ------------------------------------------------------------------ */

	private static function register(): void {
		self::handle_preflight();
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			self::oauth_error( 'invalid_request', 'Použi POST.', 405 );
		}
		$body = json_decode( (string) file_get_contents( 'php://input' ), true );
		if ( ! is_array( $body ) ) {
			self::oauth_error( 'invalid_client_metadata', 'Telo požiadavky musí byť JSON.' );
		}
		$uris = $body['redirect_uris'] ?? array();
		if ( ! is_array( $uris ) || ! $uris ) {
			self::oauth_error( 'invalid_redirect_uri', 'Chýba redirect_uris.' );
		}
		foreach ( $uris as $uri ) {
			if ( ! is_string( $uri ) || ! self::redirect_uri_allowed( $uri ) ) {
				self::oauth_error( 'invalid_redirect_uri', 'Nepovolená návratová adresa.' );
			}
		}
		$client_id = 'kmm_' . KMM_Crypto::random_token( 16 );
		$name      = isset( $body['client_name'] ) ? sanitize_text_field( (string) $body['client_name'] ) : 'Claude';
		KMM_Store::put(
			'client',
			$client_id,
			0,
			$client_id,
			array(
				'redirect_uris' => array_values( $uris ),
				'client_name'   => $name,
			),
			0
		);
		self::json(
			array(
				'client_id'                  => $client_id,
				'client_id_issued_at'        => time(),
				'client_name'                => $name,
				'redirect_uris'              => array_values( $uris ),
				'grant_types'                => array( 'authorization_code', 'refresh_token' ),
				'response_types'             => array( 'code' ),
				'token_endpoint_auth_method' => 'none',
			),
			201
		);
	}

	/* ------------------------------------------------------------------ */
	/* Autorizácia                                                        */
	/* ------------------------------------------------------------------ */

	private static function authorize(): void {
		$src = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) ? $_POST : $_GET;
		$p   = array();
		foreach ( array( 'response_type', 'client_id', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'state', 'scope', 'resource' ) as $k ) {
			$p[ $k ] = isset( $src[ $k ] ) ? (string) wp_unslash( $src[ $k ] ) : '';
		}

		// Chyby klienta/adresy sa zobrazia priamo (nesmie sa presmerovať na neovereného klienta).
		$client = '' !== $p['client_id'] ? KMM_Store::get( 'client', $p['client_id'] ) : null;
		if ( ! $client ) {
			self::error_page( 'Neznámy klient. Skús konektor v Claude odpojiť a pripojiť znova.' );
		}
		if ( ! in_array( $p['redirect_uri'], (array) ( $client['data']['redirect_uris'] ?? array() ), true ) ) {
			self::error_page( 'Návratová adresa nesúhlasí s registráciou klienta.' );
		}

		if ( 'code' !== $p['response_type'] ) {
			self::redirect_error( $p, 'unsupported_response_type' );
		}
		if ( '' === $p['code_challenge'] || 'S256' !== $p['code_challenge_method'] ) {
			self::redirect_error( $p, 'invalid_request', 'Vyžaduje sa PKCE (S256).' );
		}

		if ( ! is_user_logged_in() ) {
			$current = home_url( '/kmm-oauth/authorize' ) . '?' . http_build_query( array_filter( $p, 'strlen' ) );
			wp_safe_redirect( wp_login_url( $current ) );
			exit;
		}

		$user = wp_get_current_user();
		if ( ! KMM_Settings::user_allowed( $user ) ) {
			self::error_page( 'Tvoj WordPress účet nemá povolený prístup ku konektoru KaSS Mail. Požiadaj administrátora webu.' );
		}

		if ( 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			if ( ! isset( $_POST['_kmm_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_kmm_nonce'] ) ), 'kmm_authorize' ) ) {
				self::error_page( 'Platnosť formulára vypršala. Skús to znova z Claude.' );
			}
			if ( empty( $_POST['approve'] ) ) {
				self::redirect_error( $p, 'access_denied', 'Používateľ prístup zamietol.' );
			}
			$code = KMM_Crypto::random_token( 32 );
			KMM_Store::put(
				'code',
				$code,
				(int) $user->ID,
				$p['client_id'],
				array(
					'redirect_uri'   => $p['redirect_uri'],
					'code_challenge' => $p['code_challenge'],
					'resource'       => $p['resource'],
				),
				self::CODE_TTL
			);
			self::redirect_to_client( $p['redirect_uri'], array( 'code' => $code, 'state' => $p['state'], 'iss' => KMM_Settings::issuer() ) );
		}

		self::consent_page( $p, $user, (string) ( $client['data']['client_name'] ?? 'Claude' ) );
	}

	private static function redirect_to_client( string $redirect_uri, array $params ): void {
		$params = array_filter( $params, 'strlen' );
		$sep    = strpos( $redirect_uri, '?' ) === false ? '?' : '&';
		// wp_redirect (nie safe) – cieľ bol overený voči registrácii klienta.
		wp_redirect( $redirect_uri . $sep . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 ) );
		exit;
	}

	private static function redirect_error( array $p, string $error, string $desc = '' ): void {
		self::redirect_to_client(
			$p['redirect_uri'],
			array(
				'error'             => $error,
				'error_description' => $desc,
				'state'             => $p['state'],
			)
		);
	}

	private static function page_head( string $title ): void {
		status_header( 200 );
		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'X-Frame-Options: DENY' );
		echo '<!doctype html><html lang="sk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
		echo '<title>' . esc_html( $title ) . '</title>';
		echo '<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f3f3f1;color:#1d1d1b;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}'
			. '.box{background:#fff;max-width:440px;width:92%;padding:32px;border-radius:14px;box-shadow:0 2px 18px rgba(0,0,0,.08)}'
			. 'h1{font-size:20px;margin:0 0 12px}p,li{line-height:1.5;font-size:15px}ul{padding-left:20px}'
			. '.row{display:flex;gap:10px;margin-top:22px}button{flex:1;padding:12px;border-radius:9px;border:1px solid #1d1d1b;font-size:15px;cursor:pointer;background:#fff}'
			. 'button.primary{background:#1d1d1b;color:#fff}.muted{color:#6b6b66;font-size:13px}</style></head><body><div class="box">';
	}

	private static function consent_page( array $p, WP_User $user, string $client_name ): void {
		$accounts = KMM_Google::accounts( (int) $user->ID );
		self::page_head( 'Povoliť prístup – KaSS Mail' );
		echo '<h1>Povoliť ' . esc_html( $client_name ) . ' prístup k pošte?</h1>';
		echo '<p>Prihlásený ako <strong>' . esc_html( $user->display_name ) . '</strong> (' . esc_html( $user->user_login ) . ').</p>';
		echo '<p>Claude bude môcť:</p><ul><li>vyhľadávať a čítať maily v tvojich pripojených účtoch</li>';
		if ( KMM_Settings::drafts_enabled() ) {
			echo '<li>vytvárať koncepty (neodosiela ich – posielaš ty)</li>';
		}
		if ( KMM_Settings::calendar_enabled() ) {
			echo '<li>čítať tvoj kalendár a pridávať doň udalosti</li>';
		}
		echo '</ul>';
		if ( $accounts ) {
			echo '<p class="muted">Pripojené účty: ' . esc_html( implode( ', ', array_keys( $accounts ) ) ) . '</p>';
		} else {
			echo '<p class="muted">Zatiaľ nemáš pripojený žiadny Gmail účet. Pripoj ho vo WordPresse v menu <em>Moje maily</em>.</p>';
		}
		echo '<form method="post" action="' . esc_url( home_url( '/kmm-oauth/authorize' ) ) . '">';
		wp_nonce_field( 'kmm_authorize', '_kmm_nonce' );
		foreach ( $p as $k => $v ) {
			echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">';
		}
		echo '<div class="row"><button type="submit" name="deny" value="1">Zamietnuť</button>';
		echo '<button type="submit" class="primary" name="approve" value="1">Povoliť</button></div></form>';
		echo '</div></body></html>';
		exit;
	}

	public static function error_page( string $message ): void {
		self::page_head( 'KaSS Mail' );
		echo '<h1>Nedá sa pokračovať</h1><p>' . esc_html( $message ) . '</p></div></body></html>';
		exit;
	}

	/* ------------------------------------------------------------------ */
	/* Token                                                              */
	/* ------------------------------------------------------------------ */

	private static function token(): void {
		self::handle_preflight();
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			self::oauth_error( 'invalid_request', 'Použi POST.', 405 );
		}
		$in = wp_unslash( $_POST );
		if ( ! $in ) {
			$json = json_decode( (string) file_get_contents( 'php://input' ), true );
			$in   = is_array( $json ) ? $json : array();
		}
		$grant     = (string) ( $in['grant_type'] ?? '' );
		$client_id = (string) ( $in['client_id'] ?? '' );

		if ( '' === $client_id || ! KMM_Store::get( 'client', $client_id ) ) {
			self::oauth_error( 'invalid_client', 'Neznámy klient.', 401 );
		}

		if ( 'authorization_code' === $grant ) {
			$code   = (string) ( $in['code'] ?? '' );
			$record = '' !== $code ? KMM_Store::get( 'code', $code ) : null;
			if ( ! $record || ! KMM_Store::delete( 'code', $code ) ) {
				self::oauth_error( 'invalid_grant', 'Kód je neplatný alebo už bol použitý.' );
			}
			if ( $record['client_id'] !== $client_id ) {
				self::oauth_error( 'invalid_grant', 'Kód patrí inému klientovi.' );
			}
			if ( ( $record['data']['redirect_uri'] ?? '' ) !== (string) ( $in['redirect_uri'] ?? '' ) ) {
				self::oauth_error( 'invalid_grant', 'redirect_uri nesúhlasí.' );
			}
			$verifier = (string) ( $in['code_verifier'] ?? '' );
			if ( ! self::pkce_ok( $verifier, (string) ( $record['data']['code_challenge'] ?? '' ) ) ) {
				self::oauth_error( 'invalid_grant', 'PKCE overenie zlyhalo.' );
			}
			self::issue_tokens( (int) $record['user_id'], $client_id );
		}

		if ( 'refresh_token' === $grant ) {
			$rt     = (string) ( $in['refresh_token'] ?? '' );
			$record = '' !== $rt ? KMM_Store::get( 'refresh', $rt ) : null;
			if ( ! $record || $record['client_id'] !== $client_id || ! KMM_Store::delete( 'refresh', $rt ) ) {
				self::oauth_error( 'invalid_grant', 'Obnovovací token je neplatný.' );
			}
			self::issue_tokens( (int) $record['user_id'], $client_id );
		}

		self::oauth_error( 'unsupported_grant_type', 'Podporované: authorization_code, refresh_token.' );
	}

	public static function pkce_ok( string $verifier, string $challenge ): bool {
		if ( strlen( $verifier ) < 43 || strlen( $verifier ) > 128 || '' === $challenge ) {
			return false;
		}
		$calc = KMM_Crypto::base64url_encode( hash( 'sha256', $verifier, true ) );
		return hash_equals( $challenge, $calc );
	}

	private static function issue_tokens( int $user_id, string $client_id ): void {
		$user = get_user_by( 'id', $user_id );
		if ( ! $user || ! KMM_Settings::user_allowed( $user ) ) {
			self::oauth_error( 'invalid_grant', 'Používateľ už nemá prístup.' );
		}
		$access  = KMM_Crypto::random_token( 32 );
		$refresh = KMM_Crypto::random_token( 32 );
		KMM_Store::put( 'access', $access, $user_id, $client_id, array(), self::ACCESS_TTL );
		KMM_Store::put( 'refresh', $refresh, $user_id, $client_id, array(), self::REFRESH_TTL );
		self::json(
			array(
				'access_token'  => $access,
				'token_type'    => 'Bearer',
				'expires_in'    => self::ACCESS_TTL,
				'refresh_token' => $refresh,
				'scope'         => self::SCOPE,
			)
		);
	}

	/* ------------------------------------------------------------------ */
	/* Overenie Bearer tokenu (pre MCP)                                   */
	/* ------------------------------------------------------------------ */

	public static function bearer_from_request(): string {
		$candidates = array(
			$_SERVER['HTTP_AUTHORIZATION'] ?? '',
			$_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '',
		);
		if ( function_exists( 'getallheaders' ) ) {
			foreach ( (array) getallheaders() as $k => $v ) {
				if ( 'authorization' === strtolower( (string) $k ) ) {
					$candidates[] = (string) $v;
				}
			}
		}
		foreach ( $candidates as $h ) {
			if ( preg_match( '/^\s*Bearer\s+(\S+)\s*$/i', (string) $h, $m ) ) {
				return $m[1];
			}
		}
		return '';
	}

	/** Vráti ID používateľa pre platný access token, inak 0. */
	public static function user_for_token( string $token ): int {
		if ( '' === $token ) {
			return 0;
		}
		$rec = KMM_Store::get( 'access', $token );
		if ( ! $rec ) {
			return 0;
		}
		$user = get_user_by( 'id', (int) $rec['user_id'] );
		return ( $user && KMM_Settings::user_allowed( $user ) ) ? (int) $user->ID : 0;
	}

	public static function www_authenticate_header(): string {
		$meta = home_url( '/kmm-oauth/.well-known/oauth-protected-resource' );
		return 'WWW-Authenticate: Bearer resource_metadata="' . $meta . '", scope="' . self::SCOPE . '"';
	}
}
