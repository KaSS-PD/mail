<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Šifrovanie citlivých údajov (Google refresh tokeny) pomocou libsodium.
 *
 * Kľúč: konštanta KMM_ENCRYPTION_KEY vo wp-config.php (odporúčané),
 * inak sa odvodí zo solí WordPressu (zmena solí = nutnosť znovu pripojiť účty).
 */
class KMM_Crypto {

	private static function key(): string {
		$material = defined( 'KMM_ENCRYPTION_KEY' ) && KMM_ENCRYPTION_KEY
			? (string) KMM_ENCRYPTION_KEY
			: wp_salt( 'auth' ) . wp_salt( 'secure_auth' );
		return hash( 'sha256', 'kmm|' . $material, true );
	}

	public static function encrypt( string $plain ): string {
		$nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$cipher = sodium_crypto_secretbox( $plain, $nonce, self::key() );
		return 'v1:' . base64_encode( $nonce . $cipher );
	}

	public static function decrypt( string $stored ): ?string {
		if ( strpos( $stored, 'v1:' ) !== 0 ) {
			return null;
		}
		$raw = base64_decode( substr( $stored, 3 ), true );
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return null;
		}
		$nonce  = substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$cipher = substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$plain  = sodium_crypto_secretbox_open( $cipher, $nonce, self::key() );
		return false === $plain ? null : $plain;
	}

	/** Náhodný token vhodný do URL. */
	public static function random_token( int $bytes = 32 ): string {
		return rtrim( strtr( base64_encode( random_bytes( $bytes ) ), '+/', '-_' ), '=' );
	}

	public static function hash_token( string $token ): string {
		return hash( 'sha256', $token );
	}

	public static function base64url_encode( string $data ): string {
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}

	public static function base64url_decode( string $data ): string {
		$data = strtr( $data, '-_', '+/' );
		$pad  = strlen( $data ) % 4;
		if ( $pad ) {
			$data .= str_repeat( '=', 4 - $pad );
		}
		return (string) base64_decode( $data );
	}
}
