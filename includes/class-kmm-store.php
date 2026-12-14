<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Úložisko OAuth klientov, autorizačných kódov a tokenov pre Claude.
 * Tokeny sa ukladajú iba ako SHA-256 hash.
 */
class KMM_Store {

	const DB_VERSION = '1';

	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'kmm_tokens';
	}

	public static function install(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table   = self::table();
		$charset = $wpdb->get_charset_collate();
		$sql     = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			token_hash char(64) NOT NULL,
			type varchar(20) NOT NULL,
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			client_id varchar(100) NOT NULL DEFAULT '',
			data longtext NULL,
			expires_at bigint(20) NOT NULL DEFAULT 0,
			created_at bigint(20) NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY token_hash (token_hash),
			KEY user_type (user_id, type),
			KEY expires_at (expires_at)
		) {$charset};";
		dbDelta( $sql );
		update_option( 'kmm_db_version', self::DB_VERSION, false );
	}

	public static function maybe_upgrade(): void {
		if ( get_option( 'kmm_db_version' ) !== self::DB_VERSION ) {
			self::install();
		}
	}

	/**
	 * @param string $type    client|code|access|refresh
	 * @param int    $ttl     sekundy, 0 = bez expirácie
	 */
	public static function put( string $type, string $plain_token, int $user_id, string $client_id, array $data, int $ttl ): void {
		global $wpdb;
		$wpdb->insert(
			self::table(),
			array(
				'token_hash' => KMM_Crypto::hash_token( $type . '|' . $plain_token ),
				'type'       => $type,
				'user_id'    => $user_id,
				'client_id'  => $client_id,
				'data'       => wp_json_encode( $data ),
				'expires_at' => $ttl > 0 ? time() + $ttl : 0,
				'created_at' => time(),
			),
			array( '%s', '%s', '%d', '%s', '%s', '%d', '%d' )
		);
	}

	/** Vráti záznam, ak existuje a neexpiroval. */
	public static function get( string $type, string $plain_token ): ?array {
		global $wpdb;
		$table = self::table();
		$row   = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE token_hash = %s AND type = %s",
				KMM_Crypto::hash_token( $type . '|' . $plain_token ),
				$type
			),
			ARRAY_A
		);
		if ( ! $row ) {
			return null;
		}
		if ( (int) $row['expires_at'] > 0 && (int) $row['expires_at'] < time() ) {
			self::delete( $type, $plain_token );
			return null;
		}
		$row['data'] = json_decode( (string) $row['data'], true ) ?: array();
		return $row;
	}

	/** Atomicky "spotrebuje" záznam (napr. autorizačný kód). Vracia true iba prvému volajúcemu. */
	public static function delete( string $type, string $plain_token ): bool {
		global $wpdb;
		$deleted = $wpdb->delete(
			self::table(),
			array(
				'token_hash' => KMM_Crypto::hash_token( $type . '|' . $plain_token ),
				'type'       => $type,
			),
			array( '%s', '%s' )
		);
		return $deleted > 0;
	}

	public static function revoke_user( int $user_id ): void {
		global $wpdb;
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE user_id = %d AND type IN ('access','refresh','code')", $user_id ) );
	}

	public static function count_active( int $user_id ): int {
		global $wpdb;
		$table = self::table();
		return (int) $wpdb->get_var(
			$wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE user_id = %d AND type = 'refresh' AND (expires_at = 0 OR expires_at > %d)", $user_id, time() )
		);
	}

	public static function cleanup(): void {
		global $wpdb;
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE expires_at > 0 AND expires_at < %d", time() ) );
	}
}
