<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class KMM_Settings {

	const OPTION = 'kmm_settings';

	public static function all(): array {
		$defaults = array(
			'google_client_id'     => '',
			'google_client_secret' => '', // šifrované
			'allowed_domains'      => 'kasspd.sk',
			'allowed_users'        => '', // loginy oddelené čiarkou; administrátori majú prístup vždy
			'allow_drafts'         => 1,
			'allow_calendar'       => 1,
		);
		$saved = get_option( self::OPTION, array() );
		return array_merge( $defaults, is_array( $saved ) ? $saved : array() );
	}

	public static function get( string $key ) {
		$all = self::all();
		return $all[ $key ] ?? null;
	}

	public static function google_client_secret(): string {
		$enc = (string) self::get( 'google_client_secret' );
		if ( '' === $enc ) {
			return '';
		}
		return (string) KMM_Crypto::decrypt( $enc );
	}

	public static function allowed_domains(): array {
		$list = array_map( 'trim', explode( ',', strtolower( (string) self::get( 'allowed_domains' ) ) ) );
		return array_values( array_filter( $list ) );
	}

	public static function drafts_enabled(): bool {
		return (bool) self::get( 'allow_drafts' );
	}

	public static function calendar_enabled(): bool {
		return (bool) self::get( 'allow_calendar' );
	}

	/** Smie používateľ používať konektor? */
	public static function user_allowed( $user ): bool {
		if ( ! $user instanceof WP_User || ! $user->exists() ) {
			return false;
		}
		if ( user_can( $user, 'manage_options' ) ) {
			return true;
		}
		$logins = array_map( 'trim', explode( ',', strtolower( (string) self::get( 'allowed_users' ) ) ) );
		return in_array( strtolower( $user->user_login ), array_filter( $logins ), true );
	}

	/** Verejná adresa MCP endpointu – tú vkladáš do Claude. */
	public static function mcp_url(): string {
		return rest_url( KMM_REST_NS . '/mcp' );
	}

	public static function issuer(): string {
		// Vydavateľ s cestou, aby sa opis servera nebil s iným pluginom na koreňovom /.well-known/.
		return untrailingslashit( home_url( '/kmm-oauth' ) );
	}

	public static function google_redirect_uri(): string {
		return home_url( '/kmm-oauth/google-callback' );
	}
}
