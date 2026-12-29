<?php
/** Operator-controlled central service URLs; never inferred from request/site data. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class OAI_Cloud_Endpoints {
	// The release advertises the new public origin; explicit legacy configuration
	// is only for a controlled transition/rollback and old cache provenance.
	const DEFAULT_ORIGIN = 'https://admintandemai.ru';
	const LEGACY_ORIGIN  = 'https://wpaiadmin.ru';

	/**
	 * The central Cloud service is hosted at an HTTPS origin, not under a
	 * per-site path. Normalize a root slash/default TLS port, reject userinfo,
	 * non-HTTPS, IP literals, query/fragment and ambiguous DNS names.
	 */
	public static function normalize_origin( $value ) {
		if ( ! is_string( $value ) || '' === $value || strlen( $value ) > 512 || trim( $value ) !== $value ) {
			return false;
		}
		$parts = parse_url( $value );
		if ( ! is_array( $parts ) || strtolower( (string) ( $parts['scheme'] ?? '' ) ) !== 'https'
			|| ! is_string( $parts['host'] ?? null ) || isset( $parts['user'] ) || isset( $parts['pass'] )
			|| isset( $parts['query'] ) || isset( $parts['fragment'] )
			|| ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] )
			|| ! in_array( (string) ( $parts['path'] ?? '' ), array( '', '/' ), true ) ) {
			return false;
		}
		$host = strtolower( $parts['host'] );
		if ( strlen( $host ) > 253 || filter_var( $host, FILTER_VALIDATE_IP )
			|| ! preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/D', $host ) ) {
			return false;
		}
		return 'https://' . $host;
	}

	public static function origin() {
		return self::normalize_origin( defined( 'WPAI_CLOUD_GATEWAY_URL' ) ? WPAI_CLOUD_GATEWAY_URL : self::DEFAULT_ORIGIN );
	}

	/**
	 * Only static service paths are available. No caller-supplied path, host,
	 * redirect or fallback. Invalid configuration means no outbound request.
	 */
	public static function url( $service ) {
		$origin = self::origin();
		if ( false === $origin ) {
			return false;
		}
		$path = match ( $service ) {
			'mcp' => '/mcp',
			'portal' => '/wpai-cloud/connect',
			'pair_callback' => '/wpai-cloud/pair/callback',
			'pair_request' => '/wp-json/wpai-cloud/v1/pairing/request',
			'usage' => '/wp-json/wpai-cloud/v1/site/usage',
			'license' => '/wp-json/wpai-cloud/v1/site/license/activate',
			default => false,
		};
		return false === $path ? false : $origin . $path;
	}
}
