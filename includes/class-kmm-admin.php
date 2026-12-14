<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class KMM_Admin {

	public static function init(): void {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_post_kmm_google_connect', array( 'KMM_Google', 'start_connect' ) );
		add_action( 'admin_post_kmm_google_disconnect', array( 'KMM_Google', 'disconnect' ) );
		add_action( 'admin_post_kmm_revoke_claude', array( __CLASS__, 'revoke_claude' ) );
		add_action( 'admin_post_kmm_save_settings', array( __CLASS__, 'save_settings' ) );
	}

	public static function menu(): void {
		if ( ! KMM_Settings::user_allowed( wp_get_current_user() ) ) {
			return;
		}
		add_menu_page( 'Moje maily', 'Moje maily', 'read', 'kmm-mail', array( __CLASS__, 'page' ), 'dashicons-email-alt', 71 );
	}

	private static function notice(): void {
		$msg = isset( $_GET['kmm_msg'] ) ? sanitize_key( $_GET['kmm_msg'] ) : '';
		if ( ! $msg ) {
			return;
		}
		$email = isset( $_GET['kmm_email'] ) ? sanitize_email( rawurldecode( wp_unslash( $_GET['kmm_email'] ) ) ) : '';
		$map   = array(
			'connected'     => array( 'success', 'Účet ' . $email . ' je pripojený.' ),
			'disconnected'  => array( 'success', 'Účet bol odpojený a prístup u Googlu odvolaný.' ),
			'revoked'       => array( 'success', 'Všetky pripojenia Claude boli odvolané. V Claude bude treba konektor pripojiť znova.' ),
			'saved'         => array( 'success', 'Nastavenia uložené.' ),
			'denied'        => array( 'warning', 'Prihlásenie u Googlu bolo zrušené.' ),
			'token_error'   => array( 'error', 'Google nevrátil prístupový token. Skontroluj Client ID, Secret a presmerovaciu adresu.' ),
			'no_refresh'    => array( 'error', 'Google nevrátil obnovovací token. Odober aplikáciu na myaccount.google.com/permissions a skús znova.' ),
			'profile_error' => array( 'error', 'Nepodarilo sa zistiť adresu účtu (je zapnuté Gmail API v Google Cloud projekte?).' ),
			'domain'        => array( 'error', 'Tento účet nie je z povolenej domény.' ),
		);
		if ( isset( $map[ $msg ] ) ) {
			printf( '<div class="notice notice-%s is-dismissible"><p>%s</p></div>', esc_attr( $map[ $msg ][0] ), esc_html( $map[ $msg ][1] ) );
		}
	}

	public static function page(): void {
		$uid      = get_current_user_id();
		$accounts = KMM_Google::accounts( $uid );
		$is_admin = current_user_can( 'manage_options' );
		$s        = KMM_Settings::all();
		?>
		<div class="wrap">
			<h1>Moje maily pre Claude</h1>
			<?php self::notice(); ?>

			<h2>1. Adresa konektora</h2>
			<p>V Claude otvor <strong>Nastavenia → Konektory → Pridať vlastný konektor</strong>, daj mu názov (napr. <em>KaSS Mail</em>) a vlož túto adresu:</p>
			<p><input type="text" class="large-text code" readonly value="<?php echo esc_attr( KMM_Settings::mcp_url() ); ?>" onclick="this.select()"></p>
			<p class="description">Pri pripájaní sa otvorí prihlásenie do tohto WordPressu – prihlás sa svojím účtom a potvrď prístup.</p>

			<h2>2. Pripojené Gmail účty</h2>
			<?php if ( ! KMM_Google::configured() ) : ?>
				<div class="notice notice-warning inline"><p>Plugin ešte nemá nastavené prepojenie s Google Cloud (Client ID a Secret). <?php echo $is_admin ? 'Vyplň ho nižšie.' : 'Požiadaj administrátora.'; ?></p></div>
			<?php endif; ?>

			<?php if ( $accounts ) : ?>
				<table class="widefat striped" style="max-width:720px">
					<thead><tr><th>Účet</th><th>Pripojený</th><th>Stav</th><th></th></tr></thead>
					<tbody>
					<?php foreach ( $accounts as $email => $info ) : ?>
						<tr>
							<td><strong><?php echo esc_html( $email ); ?></strong></td>
							<td><?php echo esc_html( wp_date( 'j. n. Y', (int) ( $info['connected'] ?? 0 ) ) ); ?></td>
							<td><?php echo empty( $info['error'] ) ? '✅ v poriadku' : '⚠️ ' . esc_html( $info['error'] ); ?></td>
							<td>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('Odpojiť <?php echo esc_js( $email ); ?>?');">
									<?php wp_nonce_field( 'kmm_google_disconnect' ); ?>
									<input type="hidden" name="action" value="kmm_google_disconnect">
									<input type="hidden" name="email" value="<?php echo esc_attr( $email ); ?>">
									<button class="button-link-delete button-link">Odpojiť</button>
								</form>
							</td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
			<?php else : ?>
				<p>Zatiaľ žiadny pripojený účet.</p>
			<?php endif; ?>

			<?php if ( KMM_Google::configured() ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px">
					<?php wp_nonce_field( 'kmm_google_connect' ); ?>
					<input type="hidden" name="action" value="kmm_google_connect">
					<button class="button button-primary">+ Pripojiť Gmail účet</button>
					<span class="description">&nbsp;Pre ďalší účet stlač znova a v Google vyber iný účet. Ak je účet pripojený, znovupripojenie ho obnoví.</span>
				</form>
			<?php endif; ?>

			<h2>3. Pripojenia Claude</h2>
			<p>Aktívne pripojenia: <strong><?php echo (int) KMM_Store::count_active( $uid ); ?></strong></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('Odvolať všetky pripojenia Claude?');">
				<?php wp_nonce_field( 'kmm_revoke_claude' ); ?>
				<input type="hidden" name="action" value="kmm_revoke_claude">
				<button class="button">Odvolať všetky pripojenia Claude</button>
			</form>

			<?php if ( $is_admin ) : ?>
				<hr style="margin:32px 0">
				<h2>Nastavenia (administrátor)</h2>
				<p>Presmerovacia adresa (Authorized redirect URI) pre Google Cloud:</p>
				<p><input type="text" class="large-text code" readonly value="<?php echo esc_attr( KMM_Settings::google_redirect_uri() ); ?>" onclick="this.select()"></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<?php wp_nonce_field( 'kmm_save_settings' ); ?>
					<input type="hidden" name="action" value="kmm_save_settings">
					<table class="form-table" role="presentation">
						<tr>
							<th><label for="kmm_cid">Google Client ID</label></th>
							<td><input id="kmm_cid" name="google_client_id" class="large-text code" value="<?php echo esc_attr( $s['google_client_id'] ); ?>"></td>
						</tr>
						<tr>
							<th><label for="kmm_cs">Google Client Secret</label></th>
							<td><input id="kmm_cs" name="google_client_secret" type="password" class="regular-text code" autocomplete="new-password" placeholder="<?php echo $s['google_client_secret'] ? '•••••••• (uložené – nechaj prázdne)' : ''; ?>"></td>
						</tr>
						<tr>
							<th><label for="kmm_dom">Povolené domény</label></th>
							<td><input id="kmm_dom" name="allowed_domains" class="regular-text" value="<?php echo esc_attr( $s['allowed_domains'] ); ?>"><p class="description">Oddelené čiarkou. Iné Gmail účty sa nedajú pripojiť.</p></td>
						</tr>
						<tr>
							<th><label for="kmm_users">Ďalší povolení používatelia</label></th>
							<td><input id="kmm_users" name="allowed_users" class="regular-text" value="<?php echo esc_attr( $s['allowed_users'] ); ?>"><p class="description">WordPress loginy oddelené čiarkou. Administrátori majú prístup vždy. Každý vidí iba svoje vlastné pripojené účty.</p></td>
						</tr>
						<tr>
							<th>Koncepty</th>
							<td><label><input type="checkbox" name="allow_drafts" value="1" <?php checked( (bool) $s['allow_drafts'] ); ?>> Povoliť Claude vytvárať koncepty</label><p class="description">Po zmene treba účty pripojiť znova (mení sa rozsah oprávnení u Googlu).</p></td>
						</tr>
						<tr>
							<th>Kalendár</th>
							<td><label><input type="checkbox" name="allow_calendar" value="1" <?php checked( (bool) $s['allow_calendar'] ); ?>> Povoliť Claude čítať kalendár a pridávať udalosti</label><p class="description">Vyžaduje zapnuté Google Calendar API v projekte. Po zapnutí treba účty pripojiť znova.</p></td>
						</tr>
					</table>
					<?php submit_button( 'Uložiť nastavenia' ); ?>
				</form>
				<?php if ( ! defined( 'KMM_ENCRYPTION_KEY' ) ) : ?>
					<div class="notice notice-info inline"><p>Odporúčanie: pridaj do <code>wp-config.php</code> riadok
					<code>define( 'KMM_ENCRYPTION_KEY', '<?php echo esc_html( KMM_Crypto::random_token( 32 ) ); ?>' );</code>
					(kľúč na šifrovanie tokenov). Po pridaní bude treba Client Secret uložiť znova a účty pripojiť znova.</p></div>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<?php
	}

	public static function revoke_claude(): void {
		check_admin_referer( 'kmm_revoke_claude' );
		KMM_Store::revoke_user( get_current_user_id() );
		wp_safe_redirect( add_query_arg( 'kmm_msg', 'revoked', admin_url( 'admin.php?page=kmm-mail' ) ) );
		exit;
	}

	public static function save_settings(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Nemáš oprávnenie.' );
		}
		check_admin_referer( 'kmm_save_settings' );
		$s                     = KMM_Settings::all();
		$s['google_client_id'] = sanitize_text_field( wp_unslash( $_POST['google_client_id'] ?? '' ) );
		$secret                = trim( (string) wp_unslash( $_POST['google_client_secret'] ?? '' ) );
		if ( '' !== $secret ) {
			$s['google_client_secret'] = KMM_Crypto::encrypt( $secret );
		}
		$s['allowed_domains'] = sanitize_text_field( wp_unslash( $_POST['allowed_domains'] ?? '' ) );
		$s['allowed_users']   = sanitize_text_field( wp_unslash( $_POST['allowed_users'] ?? '' ) );
		$s['allow_drafts']    = empty( $_POST['allow_drafts'] ) ? 0 : 1;
		$s['allow_calendar']  = empty( $_POST['allow_calendar'] ) ? 0 : 1;
		update_option( KMM_Settings::OPTION, $s, false );
		wp_safe_redirect( add_query_arg( 'kmm_msg', 'saved', admin_url( 'admin.php?page=kmm-mail' ) ) );
		exit;
	}
}
