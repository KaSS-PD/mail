<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Pripájanie Gmail účtov (Google OAuth) a volania Gmail API.
 */
class KMM_Google {

	const META      = 'kmm_google_accounts';
	const AUTH_URL  = 'https://accounts.google.com/o/oauth2/v2/auth';
	const TOKEN_URL = 'https://oauth2.googleapis.com/token';
	const API       = 'https://gmail.googleapis.com/gmail/v1/users/me/';
	const CAL_API   = 'https://www.googleapis.com/calendar/v3/';

	public static function scopes(): array {
		$scopes = array( 'https://www.googleapis.com/auth/gmail.readonly' );
		if ( KMM_Settings::drafts_enabled() ) {
			$scopes[] = 'https://www.googleapis.com/auth/gmail.compose';
		}
		if ( KMM_Settings::calendar_enabled() ) {
			$scopes[] = 'https://www.googleapis.com/auth/calendar.calendarlist.readonly';
			$scopes[] = 'https://www.googleapis.com/auth/calendar.events';
		}
		return $scopes;
	}

	public static function configured(): bool {
		return '' !== (string) KMM_Settings::get( 'google_client_id' ) && '' !== KMM_Settings::google_client_secret();
	}

	/* ------------------------------------------------------------------ */
	/* Účty používateľa                                                   */
	/* ------------------------------------------------------------------ */

	/** @return array<string,array> email => [rt, connected, error] */
	public static function accounts( int $user_id ): array {
		$acc = get_user_meta( $user_id, self::META, true );
		return is_array( $acc ) ? $acc : array();
	}

	private static function save_accounts( int $user_id, array $accounts ): void {
		update_user_meta( $user_id, self::META, $accounts );
	}

	public static function resolve_account( int $user_id, ?string $email ): array|WP_Error {
		$accounts = self::accounts( $user_id );
		if ( ! $accounts ) {
			return new WP_Error( 'kmm_no_accounts', 'Nemáš pripojený žiadny Gmail účet. Pripoj ho vo WordPresse na kasspd.sk v menu „Moje maily“.' );
		}
		if ( null === $email || '' === $email ) {
			if ( count( $accounts ) === 1 ) {
				return array( array_key_first( $accounts ) );
			}
			return array_keys( $accounts );
		}
		$email = strtolower( trim( $email ) );
		if ( ! isset( $accounts[ $email ] ) ) {
			return new WP_Error( 'kmm_unknown_account', 'Účet ' . $email . ' nie je pripojený. Pripojené: ' . implode( ', ', array_keys( $accounts ) ) );
		}
		return array( $email );
	}

	/* ------------------------------------------------------------------ */
	/* OAuth s Googlom                                                    */
	/* ------------------------------------------------------------------ */

	public static function start_connect(): void {
		if ( ! is_user_logged_in() || ! KMM_Settings::user_allowed( wp_get_current_user() ) ) {
			wp_die( 'Nemáš oprávnenie.' );
		}
		check_admin_referer( 'kmm_google_connect' );
		if ( ! self::configured() ) {
			wp_die( 'Najprv je potrebné vyplniť Google Client ID a Secret v nastaveniach pluginu.' );
		}
		$state = KMM_Crypto::random_token( 24 );
		set_transient( 'kmm_gstate_' . $state, get_current_user_id(), 15 * MINUTE_IN_SECONDS );

		$params = array(
			'client_id'              => KMM_Settings::get( 'google_client_id' ),
			'redirect_uri'           => KMM_Settings::google_redirect_uri(),
			'response_type'          => 'code',
			'scope'                  => implode( ' ', self::scopes() ),
			'access_type'            => 'offline',
			'prompt'                 => 'consent select_account',
			'include_granted_scopes' => 'true',
			'state'                  => $state,
		);
		$domains = KMM_Settings::allowed_domains();
		if ( count( $domains ) === 1 ) {
			$params['hd'] = $domains[0];
		}
		wp_redirect( self::AUTH_URL . '?' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 ) );
		exit;
	}

	public static function handle_callback(): void {
		$back  = admin_url( 'admin.php?page=kmm-mail' );
		$state = isset( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : '';
		$uid   = $state ? (int) get_transient( 'kmm_gstate_' . $state ) : 0;
		if ( $state ) {
			delete_transient( 'kmm_gstate_' . $state );
		}
		if ( ! $uid || ! is_user_logged_in() || get_current_user_id() !== $uid ) {
			KMM_OAuth_Server::error_page( 'Neplatný alebo vypršaný pokus o pripojenie. Skús to znova z menu „Moje maily“.' );
		}
		if ( isset( $_GET['error'] ) ) {
			wp_safe_redirect( add_query_arg( 'kmm_msg', 'denied', $back ) );
			exit;
		}
		$code = isset( $_GET['code'] ) ? (string) wp_unslash( $_GET['code'] ) : '';

		$resp = wp_remote_post(
			self::TOKEN_URL,
			array(
				'timeout' => 20,
				'body'    => array(
					'code'          => $code,
					'client_id'     => KMM_Settings::get( 'google_client_id' ),
					'client_secret' => KMM_Settings::google_client_secret(),
					'redirect_uri'  => KMM_Settings::google_redirect_uri(),
					'grant_type'    => 'authorization_code',
				),
			)
		);
		$data = self::decode( $resp );
		if ( is_wp_error( $data ) || empty( $data['access_token'] ) ) {
			wp_safe_redirect( add_query_arg( 'kmm_msg', 'token_error', $back ) );
			exit;
		}
		if ( empty( $data['refresh_token'] ) ) {
			// Google nevrátil refresh token – bez neho by prístup po hodine skončil.
			wp_safe_redirect( add_query_arg( 'kmm_msg', 'no_refresh', $back ) );
			exit;
		}

		$profile = self::decode(
			wp_remote_get(
				self::API . 'profile',
				array(
					'timeout' => 20,
					'headers' => array( 'Authorization' => 'Bearer ' . $data['access_token'] ),
				)
			)
		);
		$email = is_array( $profile ) ? strtolower( (string) ( $profile['emailAddress'] ?? '' ) ) : '';
		if ( '' === $email ) {
			wp_safe_redirect( add_query_arg( 'kmm_msg', 'profile_error', $back ) );
			exit;
		}
		$domain  = substr( strrchr( $email, '@' ), 1 );
		$allowed = KMM_Settings::allowed_domains();
		if ( $allowed && ! in_array( $domain, $allowed, true ) ) {
			self::revoke( (string) $data['refresh_token'] );
			wp_safe_redirect( add_query_arg( 'kmm_msg', 'domain', $back ) );
			exit;
		}

		$accounts           = self::accounts( $uid );
		$accounts[ $email ] = array(
			'rt'        => KMM_Crypto::encrypt( (string) $data['refresh_token'] ),
			'connected' => time(),
			'error'     => '',
		);
		self::save_accounts( $uid, $accounts );
		self::cache_access_token( $uid, $email, (string) $data['access_token'], (int) ( $data['expires_in'] ?? 3600 ) );

		wp_safe_redirect( add_query_arg( array( 'kmm_msg' => 'connected', 'kmm_email' => rawurlencode( $email ) ), $back ) );
		exit;
	}

	public static function disconnect(): void {
		if ( ! is_user_logged_in() ) {
			wp_die( 'Nemáš oprávnenie.' );
		}
		check_admin_referer( 'kmm_google_disconnect' );
		$email    = isset( $_POST['email'] ) ? strtolower( sanitize_email( wp_unslash( $_POST['email'] ) ) ) : '';
		$uid      = get_current_user_id();
		$accounts = self::accounts( $uid );
		if ( isset( $accounts[ $email ] ) ) {
			$rt = KMM_Crypto::decrypt( (string) $accounts[ $email ]['rt'] );
			if ( $rt ) {
				self::revoke( $rt );
			}
			unset( $accounts[ $email ] );
			self::save_accounts( $uid, $accounts );
			delete_transient( self::token_cache_key( $uid, $email ) );
		}
		wp_safe_redirect( add_query_arg( 'kmm_msg', 'disconnected', admin_url( 'admin.php?page=kmm-mail' ) ) );
		exit;
	}

	private static function revoke( string $token ): void {
		wp_remote_post( 'https://oauth2.googleapis.com/revoke', array( 'timeout' => 10, 'body' => array( 'token' => $token ) ) );
	}

	private static function token_cache_key( int $uid, string $email ): string {
		return 'kmm_gat_' . md5( $uid . '|' . $email );
	}

	private static function cache_access_token( int $uid, string $email, string $token, int $ttl ): void {
		set_transient( self::token_cache_key( $uid, $email ), KMM_Crypto::encrypt( $token ), max( 60, $ttl - 120 ) );
	}

	private static function access_token( int $uid, string $email, bool $force = false ): string|WP_Error {
		if ( ! $force ) {
			$cached = get_transient( self::token_cache_key( $uid, $email ) );
			if ( $cached ) {
				$t = KMM_Crypto::decrypt( (string) $cached );
				if ( $t ) {
					return $t;
				}
			}
		}
		$accounts = self::accounts( $uid );
		$rt       = isset( $accounts[ $email ] ) ? KMM_Crypto::decrypt( (string) $accounts[ $email ]['rt'] ) : null;
		if ( ! $rt ) {
			return new WP_Error( 'kmm_reconnect', 'Účet ' . $email . ' treba znova pripojiť v menu „Moje maily“.' );
		}
		$data = self::decode(
			wp_remote_post(
				self::TOKEN_URL,
				array(
					'timeout' => 20,
					'body'    => array(
						'client_id'     => KMM_Settings::get( 'google_client_id' ),
						'client_secret' => KMM_Settings::google_client_secret(),
						'refresh_token' => $rt,
						'grant_type'    => 'refresh_token',
					),
				)
			)
		);
		if ( is_wp_error( $data ) || empty( $data['access_token'] ) ) {
			$accounts[ $email ]['error'] = 'Prístup vypršal alebo bol odvolaný – pripoj účet znova.';
			self::save_accounts( $uid, $accounts );
			return new WP_Error( 'kmm_reconnect', 'Prístup k účtu ' . $email . ' vypršal alebo bol odvolaný. Pripoj ho znova v menu „Moje maily“ na kasspd.sk.' );
		}
		if ( ! empty( $accounts[ $email ]['error'] ) ) {
			$accounts[ $email ]['error'] = '';
			self::save_accounts( $uid, $accounts );
		}
		self::cache_access_token( $uid, $email, (string) $data['access_token'], (int) ( $data['expires_in'] ?? 3600 ) );
		return (string) $data['access_token'];
	}

	/* ------------------------------------------------------------------ */
	/* HTTP                                                               */
	/* ------------------------------------------------------------------ */

	private static function decode( $resp ): array|WP_Error {
		if ( is_wp_error( $resp ) ) {
			return $resp;
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		$body = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
		if ( $code < 200 || $code >= 300 ) {
			$msg = is_array( $body ) ? ( $body['error']['message'] ?? $body['error_description'] ?? ( is_string( $body['error'] ?? null ) ? $body['error'] : '' ) ) : '';
			return new WP_Error( 'kmm_http_' . $code, 'Google API chyba ' . $code . ( $msg ? ': ' . $msg : '' ), array( 'status' => $code ) );
		}
		return is_array( $body ) ? $body : array();
	}

	private static function api( int $uid, string $email, string $method, string $path, array $query = array(), ?array $body = null, string $base = self::API ): array|WP_Error {
		$url = $base . ltrim( $path, '/' );
		if ( $query ) {
			// metadataHeaders sa opakuje – http_build_query by ich zlúčil do poľa s [] .
			$parts = array();
			foreach ( $query as $k => $v ) {
				foreach ( (array) $v as $vv ) {
					$parts[] = rawurlencode( $k ) . '=' . rawurlencode( (string) $vv );
				}
			}
			$url .= '?' . implode( '&', $parts );
		}
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$token = self::access_token( $uid, $email, $attempt > 0 );
			if ( is_wp_error( $token ) ) {
				return $token;
			}
			$args = array(
				'method'  => $method,
				'timeout' => 30,
				'headers' => array( 'Authorization' => 'Bearer ' . $token ),
			);
			if ( null !== $body ) {
				$args['headers']['Content-Type'] = 'application/json';
				$args['body']                    = wp_json_encode( $body );
			}
			$res = self::decode( wp_remote_request( $url, $args ) );
			if ( is_wp_error( $res ) && 401 === ( $res->get_error_data()['status'] ?? 0 ) && 0 === $attempt ) {
				continue;
			}
			if ( is_wp_error( $res ) && 403 === ( $res->get_error_data()['status'] ?? 0 )
				&& preg_match( '/insufficient|scope/i', $res->get_error_message() ) ) {
				return new WP_Error( 'kmm_scope', 'Účet ' . $email . ' nemá povolený tento prístup (napr. ku kalendáru). Pripoj ho znova na kasspd.sk v menu „Moje maily“.' );
			}
			return $res;
		}
		return new WP_Error( 'kmm_auth', 'Overenie voči Googlu zlyhalo.' );
	}

	/* ------------------------------------------------------------------ */
	/* Gmail operácie                                                     */
	/* ------------------------------------------------------------------ */

	private static function header_map( array $headers ): array {
		$map = array();
		foreach ( $headers as $h ) {
			$name = strtolower( (string) ( $h['name'] ?? '' ) );
			if ( ! isset( $map[ $name ] ) ) {
				$map[ $name ] = (string) ( $h['value'] ?? '' );
			}
		}
		return $map;
	}

	public static function search( int $uid, string $query, int $max, ?string $account ): array|WP_Error {
		$emails = self::resolve_account( $uid, $account );
		if ( is_wp_error( $emails ) ) {
			return $emails;
		}
		$max    = max( 1, min( 25, $max ) );
		$out    = array();
		$errors = array();
		foreach ( $emails as $email ) {
			$list = self::api( $uid, $email, 'GET', 'threads', array_filter( array( 'q' => $query, 'maxResults' => $max ) ) );
			if ( is_wp_error( $list ) ) {
				$errors[] = $email . ': ' . $list->get_error_message();
				continue;
			}
			foreach ( (array) ( $list['threads'] ?? array() ) as $t ) {
				$th = self::api(
					$uid,
					$email,
					'GET',
					'threads/' . rawurlencode( (string) $t['id'] ),
					array(
						'format'          => 'metadata',
						'metadataHeaders' => array( 'From', 'To', 'Subject', 'Date' ),
					)
				);
				if ( is_wp_error( $th ) ) {
					continue;
				}
				$msgs  = (array) ( $th['messages'] ?? array() );
				$first = $msgs ? self::header_map( (array) ( $msgs[0]['payload']['headers'] ?? array() ) ) : array();
				$last  = $msgs ? end( $msgs ) : array();
				$lh    = $last ? self::header_map( (array) ( $last['payload']['headers'] ?? array() ) ) : array();
				$unread = false;
				foreach ( $msgs as $m ) {
					if ( in_array( 'UNREAD', (array) ( $m['labelIds'] ?? array() ), true ) ) {
						$unread = true;
					}
				}
				$out[] = array(
					'account'       => $email,
					'thread_id'     => (string) $t['id'],
					'subject'       => $first['subject'] ?? '',
					'last_from'     => $lh['from'] ?? '',
					'last_to'       => $lh['to'] ?? '',
					'last_date'     => $lh['date'] ?? '',
					'_ts'           => (int) ( $last['internalDate'] ?? 0 ),
					'message_count' => count( $msgs ),
					'unread'        => $unread,
					'snippet'       => html_entity_decode( (string) ( $last['snippet'] ?? '' ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ),
					'link'          => 'https://mail.google.com/mail/?authuser=' . rawurlencode( $email ) . '#all/' . rawurlencode( (string) $t['id'] ),
				);
			}
		}
		usort( $out, fn( $a, $b ) => $b['_ts'] <=> $a['_ts'] );
		foreach ( $out as &$row ) {
			unset( $row['_ts'] );
		}
		unset( $row );
		return array( 'threads' => $out, 'errors' => $errors );
	}

	public static function get_thread( int $uid, string $account, string $thread_id ): array|WP_Error {
		$emails = self::resolve_account( $uid, $account );
		if ( is_wp_error( $emails ) ) {
			return $emails;
		}
		if ( count( $emails ) !== 1 ) {
			return new WP_Error( 'kmm_account_required', 'Uveď parameter account (z výsledkov vyhľadávania).' );
		}
		$email = $emails[0];
		$th    = self::api( $uid, $email, 'GET', 'threads/' . rawurlencode( $thread_id ), array( 'format' => 'full' ) );
		if ( is_wp_error( $th ) ) {
			return $th;
		}
		$messages = array();
		$budget   = 60000;
		foreach ( (array) ( $th['messages'] ?? array() ) as $m ) {
			$h           = self::header_map( (array) ( $m['payload']['headers'] ?? array() ) );
			$attachments = array();
			$body        = self::extract_body( (array) ( $m['payload'] ?? array() ), $attachments );
			$limit       = max( 500, min( 15000, $budget ) );
			if ( mb_strlen( $body ) > $limit ) {
				$body = mb_substr( $body, 0, $limit ) . "\n[… text skrátený …]";
			}
			$budget    -= mb_strlen( $body );
			$messages[] = array(
				'message_id'  => (string) ( $m['id'] ?? '' ),
				'from'        => $h['from'] ?? '',
				'to'          => $h['to'] ?? '',
				'cc'          => $h['cc'] ?? '',
				'date'        => $h['date'] ?? '',
				'subject'     => $h['subject'] ?? '',
				'labels'      => array_values( (array) ( $m['labelIds'] ?? array() ) ),
				'body'        => $body,
				'attachments' => $attachments,
			);
		}
		return array(
			'account'   => $email,
			'thread_id' => $thread_id,
			'link'      => 'https://mail.google.com/mail/?authuser=' . rawurlencode( $email ) . '#all/' . rawurlencode( $thread_id ),
			'messages'  => $messages,
		);
	}

	/** Vytiahne text správy (preferuje text/plain) a zoznam príloh. */
	public static function extract_body( array $part, array &$attachments ): string {
		$plain = array();
		$html  = array();
		self::walk_parts( $part, $plain, $html, $attachments );
		if ( $plain ) {
			$text = implode( "\n\n", $plain );
		} elseif ( $html ) {
			$text = self::html_to_text( implode( "\n\n", $html ) );
		} else {
			$text = '';
		}
		$text = str_replace( array( "\r\n", "\r" ), "\n", $text );
		$text = preg_replace( "/\n{3,}/", "\n\n", $text );
		return trim( (string) $text );
	}

	private static function walk_parts( array $part, array &$plain, array &$html, array &$attachments ): void {
		$mime     = strtolower( (string) ( $part['mimeType'] ?? '' ) );
		$filename = (string) ( $part['filename'] ?? '' );
		if ( '' !== $filename ) {
			$attachments[] = array(
				'filename' => $filename,
				'mime'     => $mime,
				'size'     => (int) ( $part['body']['size'] ?? 0 ),
			);
			return;
		}
		if ( ! empty( $part['parts'] ) && is_array( $part['parts'] ) ) {
			foreach ( $part['parts'] as $p ) {
				self::walk_parts( (array) $p, $plain, $html, $attachments );
			}
			return;
		}
		$data = (string) ( $part['body']['data'] ?? '' );
		if ( '' === $data ) {
			return;
		}
		$decoded = KMM_Crypto::base64url_decode( $data );
		if ( 'text/plain' === $mime ) {
			$plain[] = $decoded;
		} elseif ( 'text/html' === $mime ) {
			$html[] = $decoded;
		}
	}

	public static function html_to_text( string $html ): string {
		$html = preg_replace( '#<(script|style|head)[^>]*>.*?</\1>#is', '', $html );
		$html = preg_replace( '#<br\s*/?>#i', "\n", (string) $html );
		$html = preg_replace( '#</(p|div|tr|li|h[1-6]|table|blockquote)>#i', "\n", (string) $html );
		$text = wp_strip_all_tags( (string) $html, false );
		$text = html_entity_decode( $text, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$text = preg_replace( "/[ \t]+/", ' ', $text );
		$text = preg_replace( "/ *\n */", "\n", (string) $text );
		return (string) $text;
	}

	/* ------------------------------------------------------------------ */
	/* Koncepty                                                           */
	/* ------------------------------------------------------------------ */

	public static function encode_header_text( string $text ): string {
		$text = str_replace( array( "\r", "\n" ), ' ', $text );
		if ( preg_match( '/[^\x20-\x7E]/', $text ) ) {
			return '=?UTF-8?B?' . base64_encode( $text ) . '?=';
		}
		return $text;
	}

	/** Prevedie "Meno <a@b.sk>, c@d.sk" na bezpečnú hlavičku; vráti WP_Error pri neplatnej adrese. */
	public static function encode_address_list( string $list ): string|WP_Error {
		$list = str_replace( array( "\r", "\n" ), ' ', $list );
		$out  = array();
		foreach ( preg_split( '/[,;]+(?=(?:[^"]*"[^"]*")*[^"]*$)/', $list ) as $item ) {
			$item = trim( (string) $item );
			if ( '' === $item ) {
				continue;
			}
			if ( preg_match( '/^(.*)<([^>]+)>$/', $item, $m ) ) {
				$name  = trim( trim( $m[1] ), '"' );
				$email = trim( $m[2] );
			} else {
				$name  = '';
				$email = $item;
			}
			if ( ! is_email( $email ) ) {
				return new WP_Error( 'kmm_bad_address', 'Neplatná e-mailová adresa: ' . $item );
			}
			if ( '' === $name ) {
				$out[] = $email;
			} elseif ( preg_match( '/[^\x20-\x7E]/', $name ) ) {
				$out[] = self::encode_header_text( $name ) . ' <' . $email . '>';
			} else {
				$out[] = '"' . str_replace( '"', '', $name ) . '" <' . $email . '>';
			}
		}
		return implode( ', ', $out );
	}

	public static function build_mime( array $headers, string $body ): string {
		$lines = array();
		foreach ( $headers as $k => $v ) {
			if ( '' !== (string) $v ) {
				$lines[] = $k . ': ' . $v;
			}
		}
		$lines[] = 'MIME-Version: 1.0';
		$lines[] = 'Content-Type: text/plain; charset=UTF-8';
		$lines[] = 'Content-Transfer-Encoding: base64';
		$body    = str_replace( array( "\r\n", "\r" ), "\n", $body );
		$body    = str_replace( "\n", "\r\n", $body );
		return implode( "\r\n", $lines ) . "\r\n\r\n" . rtrim( chunk_split( base64_encode( $body ), 76, "\r\n" ) );
	}

	public static function create_draft( int $uid, string $account, array $args ): array|WP_Error {
		if ( ! KMM_Settings::drafts_enabled() ) {
			return new WP_Error( 'kmm_drafts_off', 'Vytváranie konceptov je v nastaveniach pluginu vypnuté.' );
		}
		$emails = self::resolve_account( $uid, $account );
		if ( is_wp_error( $emails ) ) {
			return $emails;
		}
		if ( count( $emails ) !== 1 ) {
			return new WP_Error( 'kmm_account_required', 'Uveď parameter account – z ktorého účtu má byť koncept.' );
		}
		$email     = $emails[0];
		$thread_id = trim( (string) ( $args['thread_id'] ?? '' ) );
		$to        = (string) ( $args['to'] ?? '' );
		$subject   = (string) ( $args['subject'] ?? '' );
		$headers   = array();

		if ( '' !== $thread_id ) {
			$th = self::api(
				$uid,
				$email,
				'GET',
				'threads/' . rawurlencode( $thread_id ),
				array(
					'format'          => 'metadata',
					'metadataHeaders' => array( 'From', 'Reply-To', 'Subject', 'Message-ID', 'References' ),
				)
			);
			if ( is_wp_error( $th ) ) {
				return $th;
			}
			$msgs = (array) ( $th['messages'] ?? array() );
			// Odpovedá sa na poslednú správu, ktorú neposlal tento účet (ak existuje).
			$target = null;
			for ( $i = count( $msgs ) - 1; $i >= 0; $i-- ) {
				if ( ! in_array( 'SENT', (array) ( $msgs[ $i ]['labelIds'] ?? array() ), true ) ) {
					$target = $msgs[ $i ];
					break;
				}
			}
			$target = $target ?? ( $msgs ? end( $msgs ) : null );
			if ( $target ) {
				$h      = self::header_map( (array) ( $target['payload']['headers'] ?? array() ) );
				$msg_id = $h['message-id'] ?? '';
				if ( $msg_id ) {
					$headers['In-Reply-To'] = $msg_id;
					$headers['References']  = trim( ( $h['references'] ?? '' ) . ' ' . $msg_id );
				}
				if ( '' === $to ) {
					$to = $h['reply-to'] ?? ( $h['from'] ?? '' );
				}
				if ( '' === $subject ) {
					$orig    = $h['subject'] ?? '';
					$subject = preg_match( '/^\s*re\s*:/i', $orig ) ? $orig : 'Re: ' . $orig;
				}
			}
		}

		if ( '' === trim( $to ) ) {
			return new WP_Error( 'kmm_no_recipient', 'Chýba príjemca (to).' );
		}
		$to_enc = self::encode_address_list( $to );
		if ( is_wp_error( $to_enc ) ) {
			return $to_enc;
		}
		$cc_enc = '';
		if ( ! empty( $args['cc'] ) ) {
			$cc_enc = self::encode_address_list( (string) $args['cc'] );
			if ( is_wp_error( $cc_enc ) ) {
				return $cc_enc;
			}
		}

		$mime = self::build_mime(
			array_merge(
				array(
					'To'      => $to_enc,
					'Cc'      => $cc_enc,
					'Subject' => self::encode_header_text( $subject ),
				),
				$headers
			),
			(string) ( $args['body'] ?? '' )
		);

		$message = array( 'raw' => KMM_Crypto::base64url_encode( $mime ) );
		if ( '' !== $thread_id ) {
			$message['threadId'] = $thread_id;
		}
		$res = self::api( $uid, $email, 'POST', 'drafts', array(), array( 'message' => $message ) );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		return array(
			'account'  => $email,
			'draft_id' => (string) ( $res['id'] ?? '' ),
			'subject'  => $subject,
			'to'       => $to,
			'link'     => 'https://mail.google.com/mail/?authuser=' . rawurlencode( $email ) . '#drafts',
			'note'     => 'Koncept je uložený v Gmaile, neodoslal sa.',
		);
	}

	/* ------------------------------------------------------------------ */
	/* Kalendár                                                           */
	/* ------------------------------------------------------------------ */

	private static function one_account( int $uid, ?string $account ): string|WP_Error {
		$emails = self::resolve_account( $uid, $account );
		if ( is_wp_error( $emails ) ) {
			return $emails;
		}
		if ( count( $emails ) !== 1 ) {
			return new WP_Error( 'kmm_account_required', 'Uveď parameter account.' );
		}
		return $emails[0];
	}

	private static function calendar_off(): ?WP_Error {
		return KMM_Settings::calendar_enabled() ? null : new WP_Error( 'kmm_cal_off', 'Prístup ku kalendáru je v nastaveniach pluginu vypnutý.' );
	}

	public static function tz(): DateTimeZone {
		return function_exists( 'wp_timezone' ) ? wp_timezone() : new DateTimeZone( 'Europe/Bratislava' );
	}

	/** Prevedie "2026-12-16", "2026-12-16 16:00" alebo ISO s posunom na RFC3339 v časovom pásme webu. */
	public static function to_rfc3339( string $value, bool $end_of_day = false ): string|WP_Error {
		$value = trim( $value );
		try {
			if ( preg_match( '/^\d{4}-\d{2}-\d{2}$/', $value ) ) {
				$dt = new DateTimeImmutable( $value . ( $end_of_day ? ' 23:59:59' : ' 00:00:00' ), self::tz() );
			} else {
				$dt = new DateTimeImmutable( str_replace( ' ', 'T', $value ), self::tz() );
			}
		} catch ( Exception $e ) {
			return new WP_Error( 'kmm_bad_date', 'Neplatný dátum/čas: ' . $value . ' (použi napr. 2026-12-16 alebo 2026-12-16T16:00).' );
		}
		return $dt->format( DATE_RFC3339 );
	}

	public static function list_calendars( int $uid, ?string $account ): array|WP_Error {
		if ( $off = self::calendar_off() ) {
			return $off;
		}
		$email = self::one_account( $uid, $account );
		if ( is_wp_error( $email ) ) {
			return $email;
		}
		$res = self::api( $uid, $email, 'GET', 'users/me/calendarList', array( 'maxResults' => 100 ), null, self::CAL_API );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$out = array();
		foreach ( (array) ( $res['items'] ?? array() ) as $c ) {
			$out[] = array(
				'calendar_id' => (string) ( $c['id'] ?? '' ),
				'name'        => (string) ( $c['summaryOverride'] ?? $c['summary'] ?? '' ),
				'primary'     => ! empty( $c['primary'] ),
				'access'      => (string) ( $c['accessRole'] ?? '' ),
			);
		}
		return array( 'account' => $email, 'calendars' => $out );
	}

	private static function event_row( array $e ): array {
		$all_day = isset( $e['start']['date'] );
		$end     = (string) ( $e['end']['date'] ?? $e['end']['dateTime'] ?? '' );
		if ( $all_day && $end ) {
			// Google má koniec celodennej udalosti exkluzívne – ukážeme posledný deň.
			$end = gmdate( 'Y-m-d', strtotime( $end . ' -1 day' ) );
		}
		return array(
			'event_id'    => (string) ( $e['id'] ?? '' ),
			'title'       => (string) ( $e['summary'] ?? '(bez názvu)' ),
			'start'       => (string) ( $e['start']['date'] ?? $e['start']['dateTime'] ?? '' ),
			'end'         => $end,
			'all_day'     => $all_day,
			'location'    => (string) ( $e['location'] ?? '' ),
			'description' => mb_substr( wp_strip_all_tags( (string) ( $e['description'] ?? '' ) ), 0, 1500 ),
			'status'      => (string) ( $e['status'] ?? '' ),
			'link'        => (string) ( $e['htmlLink'] ?? '' ),
		);
	}

	public static function list_events( int $uid, ?string $account, array $args ): array|WP_Error {
		if ( $off = self::calendar_off() ) {
			return $off;
		}
		$email = self::one_account( $uid, $account );
		if ( is_wp_error( $email ) ) {
			return $email;
		}
		$cal  = trim( (string) ( $args['calendar_id'] ?? '' ) ) ?: 'primary';
		$from = trim( (string) ( $args['from'] ?? '' ) );
		$to   = trim( (string) ( $args['to'] ?? '' ) );
		$min  = '' !== $from ? self::to_rfc3339( $from ) : ( new DateTimeImmutable( 'today', self::tz() ) )->format( DATE_RFC3339 );
		$max  = '' !== $to ? self::to_rfc3339( $to, true ) : ( new DateTimeImmutable( 'today +14 days', self::tz() ) )->format( DATE_RFC3339 );
		if ( is_wp_error( $min ) ) {
			return $min;
		}
		if ( is_wp_error( $max ) ) {
			return $max;
		}
		$query = array(
			'timeMin'      => $min,
			'timeMax'      => $max,
			'singleEvents' => 'true',
			'orderBy'      => 'startTime',
			'maxResults'   => max( 1, min( 100, (int) ( $args['max_results'] ?? 50 ) ) ),
			'timeZone'     => self::tz()->getName(),
		);
		if ( ! empty( $args['query'] ) ) {
			$query['q'] = (string) $args['query'];
		}
		$res = self::api( $uid, $email, 'GET', 'calendars/' . rawurlencode( $cal ) . '/events', $query, null, self::CAL_API );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$events = array_map( array( __CLASS__, 'event_row' ), (array) ( $res['items'] ?? array() ) );
		return array(
			'account'     => $email,
			'calendar_id' => $cal,
			'from'        => $min,
			'to'          => $max,
			'events'      => $events,
		);
	}

	public static function create_event( int $uid, ?string $account, array $args ): array|WP_Error {
		if ( $off = self::calendar_off() ) {
			return $off;
		}
		$email = self::one_account( $uid, $account );
		if ( is_wp_error( $email ) ) {
			return $email;
		}
		$title = trim( (string) ( $args['title'] ?? '' ) );
		$start = trim( (string) ( $args['start'] ?? '' ) );
		$end   = trim( (string) ( $args['end'] ?? '' ) );
		if ( '' === $title || '' === $start ) {
			return new WP_Error( 'kmm_event_fields', 'Chýba názov (title) alebo začiatok (start).' );
		}
		$cal  = trim( (string) ( $args['calendar_id'] ?? '' ) ) ?: 'primary';
		$tz   = self::tz();
		$body = array( 'summary' => $title );

		if ( preg_match( '/^\d{4}-\d{2}-\d{2}$/', $start ) ) {
			// Celodenná udalosť – koniec je u Googlu deň PO poslednom dni.
			$last = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $end ) ? $end : $start;
			if ( $last < $start ) {
				return new WP_Error( 'kmm_event_order', 'Koniec je skôr ako začiatok.' );
			}
			$body['start'] = array( 'date' => $start );
			$body['end']   = array( 'date' => ( new DateTimeImmutable( $last, $tz ) )->modify( '+1 day' )->format( 'Y-m-d' ) );
		} else {
			$s = self::to_rfc3339( $start );
			if ( is_wp_error( $s ) ) {
				return $s;
			}
			if ( '' === $end ) {
				$e = ( new DateTimeImmutable( $s ) )->modify( '+1 hour' )->format( DATE_RFC3339 );
			} else {
				$e = self::to_rfc3339( $end );
				if ( is_wp_error( $e ) ) {
					return $e;
				}
			}
			if ( strtotime( $e ) <= strtotime( $s ) ) {
				return new WP_Error( 'kmm_event_order', 'Koniec musí byť neskôr ako začiatok.' );
			}
			$body['start'] = array( 'dateTime' => $s, 'timeZone' => $tz->getName() );
			$body['end']   = array( 'dateTime' => $e, 'timeZone' => $tz->getName() );
		}
		if ( ! empty( $args['location'] ) ) {
			$body['location'] = (string) $args['location'];
		}
		if ( ! empty( $args['description'] ) ) {
			$body['description'] = (string) $args['description'];
		}

		$res = self::api( $uid, $email, 'POST', 'calendars/' . rawurlencode( $cal ) . '/events', array( 'sendUpdates' => 'none' ), $body, self::CAL_API );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		return array(
			'account'     => $email,
			'calendar_id' => $cal,
			'event'       => self::event_row( $res ),
			'note'        => 'Udalosť je vytvorená, nikomu sa neposlala pozvánka.',
		);
	}
}
