<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * MCP server (Streamable HTTP, bez relácií) na /wp-json/kass-mail/v1/mcp.
 */
class KMM_MCP {

	const PROTOCOL_VERSIONS = array( '2025-06-18', '2025-03-26', '2024-11-05' );

	public static function init(): void {
		add_action( 'rest_api_init', array( __CLASS__, 'register_routes' ) );
	}

	public static function register_routes(): void {
		register_rest_route(
			KMM_REST_NS,
			'/mcp',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( __CLASS__, 'handle_post' ),
					'permission_callback' => '__return_true', // overenie Bearer tokenom nižšie
				),
				array(
					'methods'             => array( 'GET', 'DELETE' ),
					'callback'            => array( __CLASS__, 'handle_other' ),
					'permission_callback' => '__return_true',
				),
			)
		);
	}

	public static function handle_other( WP_REST_Request $request ): WP_REST_Response {
		$r = new WP_REST_Response( array( 'error' => 'Tento server podporuje iba POST (bez SSE streamu).' ), 405 );
		$r->header( 'Allow', 'POST' );
		return $r;
	}

	private static function unauthorized(): WP_REST_Response {
		$r = new WP_REST_Response(
			array(
				'jsonrpc' => '2.0',
				'error'   => array( 'code' => -32001, 'message' => 'Unauthorized' ),
				'id'      => null,
			),
			401
		);
		$h = KMM_OAuth_Server::www_authenticate_header();
		$r->header( 'WWW-Authenticate', trim( substr( $h, strlen( 'WWW-Authenticate:' ) ) ) );
		return $r;
	}

	public static function handle_post( WP_REST_Request $request ): WP_REST_Response {
		$user_id = KMM_OAuth_Server::user_for_token( KMM_OAuth_Server::bearer_from_request() );
		if ( ! $user_id ) {
			return self::unauthorized();
		}

		$payload = json_decode( (string) $request->get_body(), true );
		if ( ! is_array( $payload ) ) {
			return new WP_REST_Response( self::error( null, -32700, 'Parse error' ), 400 );
		}

		$is_batch = array_is_list( $payload ) && $payload !== array();
		$messages = $is_batch ? $payload : array( $payload );
		$replies  = array();
		foreach ( $messages as $msg ) {
			$reply = self::dispatch( is_array( $msg ) ? $msg : array(), $user_id );
			if ( null !== $reply ) {
				$replies[] = $reply;
			}
		}

		if ( ! $replies ) {
			return new WP_REST_Response( null, 202 );
		}
		return new WP_REST_Response( $is_batch ? $replies : $replies[0], 200 );
	}

	private static function error( $id, int $code, string $message ): array {
		return array(
			'jsonrpc' => '2.0',
			'id'      => $id,
			'error'   => array( 'code' => $code, 'message' => $message ),
		);
	}

	private static function result( $id, $result ): array {
		return array( 'jsonrpc' => '2.0', 'id' => $id, 'result' => $result );
	}

	/** Spracuje jednu JSON-RPC správu. Notifikácie (bez id) vracajú null. */
	public static function dispatch( array $msg, int $user_id ): ?array {
		$method = (string) ( $msg['method'] ?? '' );
		$has_id = array_key_exists( 'id', $msg );
		$id     = $msg['id'] ?? null;
		$params = is_array( $msg['params'] ?? null ) ? $msg['params'] : array();

		if ( ! $has_id ) {
			return null; // notifications/initialized a pod.
		}

		switch ( $method ) {
			case 'initialize':
				$requested = (string) ( $params['protocolVersion'] ?? '' );
				return self::result(
					$id,
					array(
						'protocolVersion' => in_array( $requested, self::PROTOCOL_VERSIONS, true ) ? $requested : self::PROTOCOL_VERSIONS[0],
						'capabilities'    => array( 'tools' => new stdClass() ),
						'serverInfo'      => array( 'name' => 'kass-mail', 'version' => KMM_VERSION ),
						'instructions'    => 'Prístup k Gmail účtom a kalendárom KaSS (kasspd.sk) používateľa. Najprv môžeš zavolať list_accounts. Na hľadanie používaj Gmail syntax (from:, to:, subject:, newer_than:7d, is:unread). Koncepty sa nikdy neodosielajú.',
					)
				);

			case 'ping':
				return self::result( $id, new stdClass() );

			case 'tools/list':
				return self::result( $id, array( 'tools' => self::tools() ) );

			case 'tools/call':
				$name = (string) ( $params['name'] ?? '' );
				$args = is_array( $params['arguments'] ?? null ) ? $params['arguments'] : array();
				return self::result( $id, self::call_tool( $name, $args, $user_id ) );

			case 'resources/list':
				return self::result( $id, array( 'resources' => array() ) );

			case 'prompts/list':
				return self::result( $id, array( 'prompts' => array() ) );
		}

		return self::error( $id, -32601, 'Method not found: ' . $method );
	}

	public static function tools(): array {
		$account_prop = array(
			'type'        => 'string',
			'description' => 'E-mailová adresa pripojeného účtu (napr. podujatia@kasspd.sk). Zoznam vráti list_accounts.',
		);
		$tools = array(
			array(
				'name'        => 'list_accounts',
				'title'       => 'Pripojené účty',
				'description' => 'Vráti zoznam Gmail účtov KaSS, ktoré má používateľ pripojené.',
				'inputSchema' => array( 'type' => 'object', 'properties' => new stdClass() ),
				'annotations' => array( 'readOnlyHint' => true ),
			),
			array(
				'name'        => 'search_mail',
				'title'       => 'Hľadať v pošte',
				'description' => 'Vyhľadá vlákna v Gmaile. Bez parametra account hľadá vo všetkých pripojených účtoch. Vracia náhľady – na celý obsah použi read_thread.',
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'query'       => array(
							'type'        => 'string',
							'description' => 'Gmail vyhľadávací dotaz, napr. "from:mesto newer_than:14d", "subject:plagát", "is:unread in:inbox". Prázdny = najnovšie vlákna.',
						),
						'account'     => $account_prop,
						'max_results' => array(
							'type'        => 'integer',
							'minimum'     => 1,
							'maximum'     => 25,
							'description' => 'Počet vlákien na účet (predvolene 10).',
						),
					),
				),
				'annotations' => array( 'readOnlyHint' => true ),
			),
			array(
				'name'        => 'read_thread',
				'title'       => 'Prečítať vlákno',
				'description' => 'Načíta celé e-mailové vlákno vrátane textu správ a zoznamu príloh (len názvy).',
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'account'   => $account_prop,
						'thread_id' => array( 'type' => 'string', 'description' => 'thread_id z výsledkov search_mail.' ),
					),
					'required'   => array( 'account', 'thread_id' ),
				),
				'annotations' => array( 'readOnlyHint' => true ),
			),
		);
		if ( KMM_Settings::drafts_enabled() ) {
			$tools[] = array(
				'name'        => 'create_draft',
				'title'       => 'Vytvoriť koncept',
				'description' => 'Uloží koncept e-mailu do Gmailu (NEODOSIELA ho). Pri odpovedi zadaj thread_id – príjemca a predmet sa doplnia z vlákna, ak ich nezadáš.',
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'account'   => $account_prop,
						'to'        => array( 'type' => 'string', 'description' => 'Príjemcovia oddelení čiarkou. Pri odpovedi môže byť prázdne.' ),
						'cc'        => array( 'type' => 'string', 'description' => 'Kópia, oddelené čiarkou.' ),
						'subject'   => array( 'type' => 'string', 'description' => 'Predmet. Pri odpovedi môže byť prázdny.' ),
						'body'      => array( 'type' => 'string', 'description' => 'Text správy (obyčajný text).' ),
						'thread_id' => array( 'type' => 'string', 'description' => 'Voliteľné – vlákno, na ktoré sa odpovedá.' ),
					),
					'required'   => array( 'account', 'body' ),
				),
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false ),
			);
		}
		if ( KMM_Settings::calendar_enabled() ) {
			$cal_prop = array(
				'type'        => 'string',
				'description' => 'ID kalendára z list_calendars. Prázdne = hlavný kalendár účtu.',
			);
			$tools[]  = array(
				'name'        => 'list_calendars',
				'title'       => 'Kalendáre',
				'description' => 'Vráti kalendáre, ktoré účet vidí (vlastné aj zdieľané), s ich calendar_id.',
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array( 'account' => $account_prop ),
				),
				'annotations' => array( 'readOnlyHint' => true ),
			);
			$tools[]  = array(
				'name'        => 'list_events',
				'title'       => 'Udalosti v kalendári',
				'description' => 'Udalosti v kalendári v danom období (predvolene dnes + 14 dní), zoradené podľa začiatku. Časy sú v časovom pásme Európa/Bratislava.',
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'account'     => $account_prop,
						'calendar_id' => $cal_prop,
						'from'        => array( 'type' => 'string', 'description' => 'Od – dátum (2026-12-16) alebo dátum a čas (2026-12-16T08:00).' ),
						'to'          => array( 'type' => 'string', 'description' => 'Do – dátum (vrátane celého dňa) alebo dátum a čas.' ),
						'query'       => array( 'type' => 'string', 'description' => 'Voliteľné hľadanie v názve, mieste a popise.' ),
						'max_results' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => 100 ),
					),
				),
				'annotations' => array( 'readOnlyHint' => true ),
			);
			$tools[]  = array(
				'name'        => 'create_event',
				'title'       => 'Pridať udalosť',
				'description' => 'Pridá udalosť do kalendára (bez posielania pozvánok). Celodenná: start (a voliteľne end) ako dátum 2026-12-16. S časom: 2026-12-16T16:00; bez end trvá 1 hodinu.',
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'account'     => $account_prop,
						'calendar_id' => $cal_prop,
						'title'       => array( 'type' => 'string', 'description' => 'Názov udalosti.' ),
						'start'       => array( 'type' => 'string', 'description' => 'Začiatok: 2026-12-16 alebo 2026-12-16T16:00.' ),
						'end'         => array( 'type' => 'string', 'description' => 'Koniec (voliteľné), rovnaký formát ako start. Pri celodennej posledný deň vrátane.' ),
						'location'    => array( 'type' => 'string', 'description' => 'Miesto.' ),
						'description' => array( 'type' => 'string', 'description' => 'Popis.' ),
					),
					'required'   => array( 'account', 'title', 'start' ),
				),
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false ),
			);
		}
		return $tools;
	}

	private static function text_result( $data, bool $is_error = false ): array {
		return array(
			'content' => array(
				array(
					'type' => 'text',
					'text' => is_string( $data ) ? $data : wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ),
				),
			),
			'isError' => $is_error,
		);
	}

	public static function call_tool( string $name, array $args, int $user_id ): array {
		switch ( $name ) {
			case 'list_accounts':
				$list = array();
				foreach ( KMM_Google::accounts( $user_id ) as $email => $info ) {
					$list[] = array(
						'account'   => $email,
						'connected' => wp_date( 'Y-m-d', (int) ( $info['connected'] ?? 0 ) ),
						'status'    => empty( $info['error'] ) ? 'ok' : $info['error'],
					);
				}
				if ( ! $list ) {
					return self::text_result( 'Nie je pripojený žiadny účet. Pripoj ho vo WordPresse na kasspd.sk v menu „Moje maily“.' );
				}
				return self::text_result( array( 'accounts' => $list ) );

			case 'search_mail':
				$res = KMM_Google::search(
					$user_id,
					(string) ( $args['query'] ?? '' ),
					(int) ( $args['max_results'] ?? 10 ),
					isset( $args['account'] ) ? (string) $args['account'] : null
				);
				break;

			case 'read_thread':
				$res = KMM_Google::get_thread( $user_id, (string) ( $args['account'] ?? '' ), (string) ( $args['thread_id'] ?? '' ) );
				break;

			case 'create_draft':
				$res = KMM_Google::create_draft( $user_id, (string) ( $args['account'] ?? '' ), $args );
				break;

			case 'list_calendars':
				$res = KMM_Google::list_calendars( $user_id, isset( $args['account'] ) ? (string) $args['account'] : null );
				break;

			case 'list_events':
				$res = KMM_Google::list_events( $user_id, isset( $args['account'] ) ? (string) $args['account'] : null, $args );
				break;

			case 'create_event':
				$res = KMM_Google::create_event( $user_id, isset( $args['account'] ) ? (string) $args['account'] : null, $args );
				break;

			default:
				return self::text_result( 'Neznámy nástroj: ' . $name, true );
		}

		if ( is_wp_error( $res ) ) {
			return self::text_result( $res->get_error_message(), true );
		}
		return self::text_result( $res );
	}
}
