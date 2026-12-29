<?php
/** Static preview boundary: proposed markup is never an executable site document. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class OAI_Preview_Security {
	public static function nonce() {
		return base64_encode( random_bytes( 24 ) );}
	public static function origin() {
		$p = wp_parse_url( rest_url( '/' ) );
		if ( ! is_array( $p ) || ! in_array( $p['scheme'] ?? '', array( 'http', 'https' ), true ) || ! is_string( $p['host'] ?? null ) || ! preg_match( '/^[a-zA-Z0-9.-]+$/D', $p['host'] ) ) {
			return false;
		}
		$port = $p['port'] ?? null;
		return $p['scheme'] . '://' . $p['host'] . ( null !== $port ? ':' . (int) $port : '' );
	}
	/** Response-level sandbox also protects a directly opened signed preview URL. */
	public static function policy( $mode, $nonce = '' ) {
		$origin = self::origin();
		if ( false === $origin || ( 'static' !== $mode && 'overlay' !== $mode && ! preg_match( '/^[A-Za-z0-9+\/]{32}$/D', $nonce ) ) ) {
			return false;
		}
		$paths = array();
		foreach ( array( content_url( '/' ), includes_url( '/' ) ) as $asset_url ) {
			$p    = wp_parse_url( $asset_url );
			$base = isset( $p['scheme'], $p['host'] ) ? $p['scheme'] . '://' . $p['host'] . ( isset( $p['port'] ) ? ':' . (int) $p['port'] : '' ) : '';
			$path = $p['path'] ?? '';
			if ( $base === $origin && preg_match( '#^/[A-Za-z0-9._/-]+/$#D', $path ) && ! str_contains( $path, '..' ) ) {
				$paths[] = $origin . $path;
			}
		}
		$static_sources = $paths ? implode( ' ', array_unique( $paths ) ) : '';
		$asset          = $paths ? $static_sources . ' data:' : 'data:';
		$script         = "'none'";
		$sandbox        = 'sandbox;';
		$frame          = "'none'";
		$connect        = "'none'";
		if ( 'qa' === $mode ) {
			$script  = "'nonce-" . $nonce . "'";
			$sandbox = 'sandbox allow-scripts;';
		} elseif ( 'overlay' === $mode ) {
			$sandbox = 'sandbox allow-same-origin;';
		} elseif ( 'shell' === $mode ) {
			$script      = "'nonce-" . $nonce . "'";
				$sandbox = '';
				$frame   = "'self'";
				$connect = "'self'";
		} elseif ( 'static' !== $mode ) {
			return false;
		}
		return "default-src 'none'; script-src $script; script-src-attr 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; connect-src $connect; frame-src $frame; worker-src 'none'; media-src 'none'; manifest-src 'none'; frame-ancestors 'self'; style-src $static_sources 'unsafe-inline'; img-src $asset; font-src $asset; $sandbox";
	}
	public static function headers( $mode, $nonce = '' ) {
		$policy = self::policy( $mode, $nonce );
		if ( false === $policy ) {
			return new WP_Error( 'oai_preview_isolation', 'Could not establish a safe preview origin', array( 'status' => 503 ) );
		}
		nocache_headers();
		status_header( 200 );
		header( 'Content-Type: text/html; charset=' . get_bloginfo( 'charset' ) );
		header( 'Content-Security-Policy: ' . $policy );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Robots-Tag: noindex, nofollow' );
		return true;
	}
	/** All data inside a trusted script is JSON encoded without literal HTML delimiters. */
	public static function json( $value ) {
		return wp_json_encode( $value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE );}
	/** A preview-only CSS subset; never execute or fetch content via proposed CSS. */
	public static function css( $value ) {
		if ( ! is_string( $value ) || strlen( $value ) > 262144 || preg_match( '/[<>\\\\]|\/\*|@import|@font-face|url\s*\(|(?:-webkit-)?image-set\s*\(|image\s*\(|expression\s*\(|behavior\s*:|-moz-binding|javascript:|https?:|\/\//i', $value ) ) {
			return '';
		}
		return $value;
	}
	/** Preserve static layout, not active elements, navigations, forms or script attributes. */
	public static function markup( $html ) {
		if ( ! is_string( $html ) ) {
			return '';
		}
		$styles = '';
		$html   = preg_replace_callback(
			'/<style\b[^>]*>(.*?)<\/style\s*>/is',
			static function ( $m ) use ( &$styles ) {
				$safe = self::css( $m[1] );
				if ( '' !== $safe ) {
					$styles .= '<style>' . $safe . '</style>';
				}return '';
			},
			$html
		);
		// KSES is the HTML allowlist; dropping paired active blocks also avoids showing source text.
		$html    = preg_replace( '/<(script|iframe|object|embed|form|noscript|template|svg|math)\b[^>]*>.*?<\/\1\s*>/is', '', $html );
		$allowed = wp_kses_allowed_html( 'post' );
		foreach ( array( 'script', 'iframe', 'object', 'embed', 'form', 'input', 'select', 'textarea', 'link', 'meta', 'base', 'style', 'svg', 'math', 'template', 'noscript', 'audio', 'video', 'source', 'track' ) as $tag ) {
			unset( $allowed[ $tag ] );
		}
		foreach ( $allowed as $tag => &$attrs ) {
			if ( ! is_array( $attrs ) ) {
				continue;
			}foreach ( array_keys( $attrs ) as $key ) {
				if ( str_starts_with( strtolower( $key ), 'on' ) || in_array( strtolower( $key ), array( 'href', 'target', 'ping', 'download', 'action', 'form', 'formaction', 'srcdoc', 'contenteditable', 'autofocus', 'is', 'nonce' ), true ) ) {
					unset( $attrs[ $key ] );
				}
			}
		}
		unset( $attrs );
		return $styles . wp_kses( $html, $allowed, array( 'https', 'http' ) );
	}
	/** Read-only migration/preview guard for historical and new pending creation artifacts. */
	public static function pending_artifact( $post_id ) {
		$post_id = absint( $post_id );
		$post    = $post_id ? get_post( $post_id ) : null;
		if ( ! $post || ! in_array( $post->post_status, array( 'draft', 'pending', 'auto-draft' ), true ) ) {
			return 0;
		}
		global $wpdb;
		$marker = get_post_meta( $post_id, '_oai_sandbox_artifact', true ) || get_post_meta( $post_id, '_oai_elementor_single_source', true ) === '1';
		if ( ! class_exists( 'OAI_DB' ) || ! is_object( $wpdb ) ) {
			return $marker ? new WP_Error( 'oai_preview_history', 'Pending draft history unavailable' ) : 0;
		}
		$id = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE ((type=%s AND target=%s) OR (type=%s AND target=%s)) AND status NOT IN (%s,%s,%s,%s,%s) ORDER BY id DESC LIMIT 1', OAI_DB::table(), 'post_create', 'post:' . $post_id, 'elementor_page_create', 'elementor_page:' . $post_id, 'applied', 'proved', 'rolled_back', 'rejected', 'expired' ) );
		if ( '' !== $wpdb->last_error ) {
			return $marker ? new WP_Error( 'oai_preview_history', 'Pending draft history unavailable' ) : 0;
		}
		return null === $id ? 0 : absint( $id );
	}
	public static function guard_preview() {
		if ( ! is_preview() ) {
			return;
		}
		$id = get_queried_object_id();
		if ( ! $id || ! current_user_can( 'edit_post', $id ) ) {
			return;
		}
		$operation = self::pending_artifact( $id );
		if ( is_wp_error( $operation ) ) {
			wp_die( esc_html( $operation->get_error_message() ), '', array( 'response' => 409 ) );
		}
		if ( ! $operation ) {
			return;
		}
		$expires = time() + OAI_REST::PREVIEW_TTL;
		$url     = add_query_arg(
			array(
				'preview_token' => OAI_REST::preview_token( $operation, $expires ),
				'expires'       => $expires,
			),
			rest_url( 'okean-ai/v1/preview-page/' . $operation )
		);
		if ( wp_safe_redirect( $url, 302, 'AdminTandem AI' ) ) {
			exit;
		}
		wp_die( esc_html__( 'Pending sandbox draft must be reviewed through AdminTandem AI.', 'okean-ai-admin' ), '', array( 'response' => 409 ) );
	}
	public static function guard_editor() {
		$id = isset( $_GET['post'] ) && is_string( $_GET['post'] ) ? absint( wp_unslash( $_GET['post'] ) ) : 0;
		if ( ! $id || ! current_user_can( 'edit_post', $id ) ) {
			return;
		}
		$operation = self::pending_artifact( $id );
		if ( is_wp_error( $operation ) || $operation ) {
			$review = admin_url( 'admin.php?page=okean-ai-admin' );
			wp_die(
				esc_html__( 'Review the pending sandbox draft in AdminTandem AI before editing it. Active content is never rendered in the normal editor before approval.', 'okean-ai-admin' ) . ' <a href="' . esc_url( $review ) . '">' . esc_html__( 'Open operation review', 'okean-ai-admin' ) . '</a>',
				'',
				array(
					'response'  => 409,
					'back_link' => true,
				)
			);
		}
	}
	/** Pending Elementor content may not invoke arbitrary widget/shortcode/dynamic-tag renderers. */
	public static function static_settings( $settings, $depth = 0 ) {
		if ( ! is_array( $settings ) || $depth > 30 ) {
			return false;
		}
		foreach ( $settings as $key => $value ) {
			if ( is_string( $key ) && in_array( strtolower( $key ), array( '__dynamic__', 'shortcode' ), true ) && ! empty( $value ) ) {
				return false;
			}
			if ( is_array( $value ) && ! self::static_settings( $value, $depth + 1 ) ) {
				return false;
			}
		}
		return true;
	}
	public static function static_elementor( $post_id ) {
		$nodes = get_post_meta( $post_id, '_elementor_data', true );
		if ( is_string( $nodes ) ) {
			$nodes = json_decode( $nodes, true, 64 );
		}
		return self::static_nodes( $nodes );
	}
	public static function static_nodes( $nodes ) {
		if ( ! is_array( $nodes ) ) {
			return false;
		}
		$allowed = array( 'heading', 'text-editor', 'html', 'image', 'button', 'divider', 'spacer', 'icon', 'icon-box', 'image-box', 'icon-list' );
		$walk    = static function ( $items, $depth = 0 ) use ( &$walk, $allowed ) {
			if ( $depth > 30 || ! is_array( $items ) ) {
				return false;
			}
			foreach ( $items as $node ) {
				if ( ! is_array( $node ) || ! in_array( $node['elType'] ?? '', array( 'section', 'column', 'container', 'widget' ), true ) ) {
					return false;
				}
				if ( ( $node['elType'] ?? '' ) === 'widget' && ! in_array( $node['widgetType'] ?? '', $allowed, true ) ) {
					return false;
				}
				if ( ! self::static_settings( $node['settings'] ?? array() ) ) {
					return false;
				}
				if ( isset( $node['elements'] ) && ! $walk( $node['elements'], $depth + 1 ) ) {
					return false;
				}
			}
			return true;
		};
		return $walk( $nodes );
	}
}
