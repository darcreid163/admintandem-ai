<?php
/** Prevent two Native editions sharing the same PHP symbols or site data. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class OAI_Profile_Guard {
	private static function site_active( $other, $site_id = null ) {
		$active = null === $site_id
			? get_option( 'active_plugins', array() )
			: get_blog_option( $site_id, 'active_plugins', array() );
		return in_array( $other, (array) $active, true );
	}

	private static function network_active( $other ) {
		return is_multisite() &&
			array_key_exists( $other, (array) get_site_option( 'active_sitewide_plugins', array() ) );
	}

	private static function any_site_active( $other ) {
		if ( self::network_active( $other ) || self::site_active( $other ) ) {
			return true;
		}
		if ( ! is_multisite() ) {
			return false;
		}
		$offset = 0;
		do {
			$ids = get_sites(
				array(
					'fields'     => 'ids',
					'number'     => 100,
					'offset'     => $offset,
					'network_id' => get_current_network_id(),
				)
			);
			foreach ( $ids as $site_id ) {
				if ( self::site_active( $other, (int) $site_id ) ) {
					return true;
				}
			}
			$offset += count( $ids );
		} while ( count( $ids ) === 100 );
		return false;
	}

	/**
	 * The historical editorial beta created its own publication operation type.
	 * New editions cannot safely resume it using unrelated operation handlers.
	 * Read the authoritative table only when switching a schema-26+ build.
	 * Applied/rolled-back/rejected/expired historical records are retained.
	 */
	private static function legacy_publication_unresolved( $build_id ) {
		$previous = (string) get_option( 'oai_runtime_build_id', '' );
		if ( '' === $build_id || $previous === $build_id || (int) get_option( 'oai_db_version', 0 ) < 26 ) {
			return false;
		}
		global $wpdb;
		if ( ! isset( $wpdb ) || ! method_exists( $wpdb, 'get_var' ) ) {
			return true;
		}
		$table  = $wpdb->prefix . 'oai_operations';
		$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		if ( '' !== $wpdb->last_error || $exists !== $table ) {
			return true;
		}
		$pending = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT id FROM %i WHERE type=%s AND status NOT IN (%s,%s,%s,%s,%s) LIMIT 1',
				$table,
				'editorial_publication',
				'applied',
				'proved',
				'rolled_back',
				'rejected',
				'expired'
			)
		);
		return '' !== $wpdb->last_error || null !== $pending;
	}

	private static function legacy_message() {
		return __( 'An unfinished editorial publication from the previous beta exists, or its history cannot be checked. Restore or reactivate the previous edition and resolve that operation before switching. Do not uninstall either edition. Historical records are not deleted.', 'okean-ai-admin' );
	}

	private static function message() {
		return __( 'Another AdminTandem AI Native edition is active. Deactivate that edition before switching. Do not uninstall it; the editions share site identity, pairing and operation data.', 'okean-ai-admin' );
	}

	private static function refuse_activation( $message = null ) {
		wp_die(
			esc_html( $message ?? self::message() ),
			'',
			array(
				'response'  => 409,
				'back_link' => true,
			)
		);
	}

	public static function boot( $file, $other, $build_id = '' ) {
		// Also handle a legacy edition that was loaded before this guard existed.
		$blocked        = defined( 'OAI_VERSION' ) || self::site_active( $other ) || self::network_active( $other );
		$legacy_blocked = ! $blocked && self::legacy_publication_unresolved( $build_id );
		if ( $blocked || $legacy_blocked ) {
			$message = $legacy_blocked ? self::legacy_message() : self::message();
			register_activation_hook(
				$file,
				static function () use ( $message ) {
					self::refuse_activation( $message );
				}
			);
			$notice = static function () use ( $message ) {
				if ( current_user_can( 'activate_plugins' ) ) {
					echo '<div class="notice notice-error"><p>' . esc_html( $message ) . '</p></div>';
				}
			};
			add_action( 'admin_notices', $notice );
			add_action( 'network_admin_notices', $notice );
			return false;
		}
		// Network activation must not shadow a counterpart active on another site.
		register_activation_hook(
			$file,
			static function ( $network_wide = false ) use ( $other ) {
				if ( $network_wide && self::any_site_active( $other ) ) {
					self::refuse_activation();
				}
			}
		);
		return true;
	}

	public static function activation_blocked() {
		self::refuse_activation();
	}
}
