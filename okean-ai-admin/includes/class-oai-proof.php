<?php
/** Авторские права Андриянов Н.Г. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
class OAI_Proof {
	public static function make( $id ) {
		$r = OAI_DB::get( $id );
		if ( ! $r ) {
			return null;
		}
		$status = (string) $r['status'];
		$phase  = self::proof_phase( $status );
		if ( in_array( $status, array( 'pending', 'approved', 'applying' ), true ) ) {
			return array(
				'proof_kind'      => 'preflight',
				'operation_id'    => $r['operation_id'],
				'status'          => $status,
				'phase'           => OAI_Lifecycle::phase( $status ),
				'verified'        => false,
				'execution_proof' => false,
				'generated_at'    => gmdate( 'c' ),
				'plugin'          => OAI_VERSION,
				'build_id'        => OAI_BUILD_ID,
			);
		}
		$snapshot = self::snapshot( $r );
		if ( null === $snapshot ) {
			return self::unavailable( $r, $phase, 'invalid_stored_evidence' );
		}
		$stored = self::stored( $r );
		if ( is_array( $stored ) ) {
			// Preserve only an internally consistent historical receipt. A previous
			// Apply proof is not a rollback proof. The known legacy empty digest also
			// cannot attest anything; a new read-only verification may be generated.
			if ( ( $stored['proof_kind'] ?? '' ) !== 'unavailable' || ! in_array( $stored['reason'] ?? '', array( 'proof_phase_mismatch', 'legacy_empty_digest' ), true ) ) {
				return $stored;
			}
		}
		$expected     = 'rollback' === $phase ? $snapshot['before'] : $snapshot['applied'];
		$verification = class_exists( 'OAI_Verify' ) ? OAI_Verify::operation( $id, $expected, $phase ) : null;
		$hashes       = self::hashes( $r, $snapshot, $verification );
		if ( null === $hashes ) {
			return self::unavailable( $r, $phase, 'evidence_serialization_failed' );
		}
		return array(
			'proof_kind'   => 'execution',
			'algorithm'    => 'sha256',
			'hash'         => $hashes['hash'],
			'payload_hash' => $hashes['payload_hash'],
			'verification' => $verification,
			'phase'        => $phase,
			'verified'     => is_array( $verification ) && ! empty( $verification['verified'] ),
			'generated_at' => gmdate( 'c' ),
			'plugin'       => OAI_VERSION,
			'build_id'     => OAI_BUILD_ID,
			'copyright'    => OAI_COPYRIGHT,
		);
	}
	/** Validate an immutable stored receipt against its operation ledger, without
	 * reading current site content or rewriting the stored receipt. This is
	 * historical evidence integrity, not a fresh verification of the live site. */
	public static function stored( $row ) {
		$raw   = $row['proof'] ?? null;
		$phase = self::proof_phase( (string) ( $row['status'] ?? '' ) );
		if ( null === $raw || '' === $raw ) {
			return null;
		}
		if ( ! is_string( $raw ) ) {
			return self::unavailable( $row, $phase, 'invalid_stored_proof' );
		}
		$stored = json_decode( $raw, true );
		if ( json_last_error() !== JSON_ERROR_NONE ) {
			return self::unavailable( $row, $phase, 'invalid_stored_proof' );
		}
		if ( null === $stored ) {
			return null;
		}
		if ( ! is_array( $stored ) ) {
			return self::unavailable( $row, $phase, 'invalid_stored_proof' );
		}
		if ( in_array( (string) ( $row['status'] ?? '' ), array( 'pending', 'approved', 'applying' ), true ) ) {
			return self::unavailable( $row, $phase, 'proof_not_terminal' );
		}
		// Respect an explicitly unavailable historical proof, but never trust a
		// verified flag or digest associated with an unavailable envelope.
		if ( ( $stored['proof_kind'] ?? '' ) === 'unavailable' ) {
			return self::unavailable( $row, $phase, 'stored_proof_unavailable' );
		}
		if ( ! in_array( $stored['phase'] ?? null, array( 'after', 'rollback' ), true ) ) {
			return self::unavailable( $row, $phase, 'invalid_stored_proof' );
		}
		if ( $stored['phase'] !== $phase ) {
			return self::unavailable( $row, $phase, 'proof_phase_mismatch' );
		}
		if ( ( $stored['hash'] ?? null ) === hash( 'sha256', '' ) ) {
			return self::unavailable( $row, $phase, 'legacy_empty_digest' );
		}
		if ( ( $stored['proof_kind'] ?? '' ) !== 'execution' || ( $stored['algorithm'] ?? '' ) !== 'sha256'
		|| ! is_string( $stored['hash'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $stored['hash'] )
		|| ! is_string( $stored['payload_hash'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $stored['payload_hash'] )
		|| ! array_key_exists( 'verification', $stored ) || ! is_bool( $stored['verified'] ?? null )
		|| $stored['verified'] !== ( is_array( $stored['verification'] ) && ! empty( $stored['verification']['verified'] ) ) ) {
			return self::unavailable( $row, $phase, 'invalid_stored_proof' );
		}
		$snapshot = self::snapshot( $row );
		if ( null === $snapshot ) {
			return self::unavailable( $row, $phase, 'invalid_stored_evidence' );
		}
		// Decode the original verification object separately: an empty JSON object
		// and an empty array have different serialized bytes in the original hash.
		$object = json_decode( $raw );
		if ( ! ( $object instanceof stdClass ) || ! property_exists( $object, 'verification' ) ) {
			return self::unavailable( $row, $phase, 'invalid_stored_proof' );
		}
		$hashes = self::hashes( $row, $snapshot, $object->verification );
		if ( null === $hashes || ! hash_equals( $hashes['hash'], $stored['hash'] ) || ! hash_equals( $hashes['payload_hash'], $stored['payload_hash'] ) ) {
			return self::unavailable( $row, $phase, 'stored_proof_mismatch' );
		}
		return $stored;
	}
	private static function proof_phase( $status ) {
		return in_array( $status, array( 'rolled_back', 'rollback_failed' ), true ) ? 'rollback' : 'after';}
	private static function snapshot( $row ) {
		// A malformed ledger value is not the same as an intentional JSON null.
		$after         = json_decode( (string) ( $row['after_data'] ?? '' ), true );
		$after_valid   = json_last_error() === JSON_ERROR_NONE;
		$before        = json_decode( (string) ( $row['before_data'] ?? '' ), true );
		$before_valid  = json_last_error() === JSON_ERROR_NONE;
		$applied_raw   = $row['applied_data'] ?? null;
		$applied       = json_decode( (string) $applied_raw, true );
		$applied_valid = null === $applied_raw || '' === $applied_raw || json_last_error() === JSON_ERROR_NONE;
		$meta          = json_decode( (string) ( $row['meta_data'] ?? '' ), true );
		$meta_valid    = json_last_error() === JSON_ERROR_NONE;
		if ( ! $after_valid || ! $before_valid || ! $applied_valid || ! $meta_valid ) {
			return null;
		}
		// Attest the canonical state that Apply verified, not the pre-save request.
		if ( null === $applied || null === $applied_raw || '' === $applied_raw ) {
			$applied = $after;
		}
		return array(
			'before'  => $before,
			'after'   => $after,
			'applied' => $applied,
			'meta'    => $meta,
		);
	}
	private static function hashes( $row, $snapshot, $verification ) {
		$payload         = array(
			'operation_id' => $row['operation_id'],
			'type'         => $row['type'],
			'target'       => $row['target'],
			'before'       => $snapshot['before'],
			'after'        => $snapshot['after'],
			'applied'      => $snapshot['applied'],
			'meta'         => $snapshot['meta'],
			'verification' => $verification,
		);
		$encoded         = wp_json_encode( $payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
		$encoded_payload = wp_json_encode( $snapshot, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
		if ( ! is_string( $encoded ) || ! is_string( $encoded_payload ) ) {
			return null;
		}
		return array(
			'hash'         => hash( 'sha256', $encoded ),
			'payload_hash' => hash( 'sha256', $encoded_payload ),
		);
	}
	private static function unavailable( $row, $phase, $reason ) {
		return array(
			'proof_kind'      => 'unavailable',
			'operation_id'    => (string) ( $row['operation_id'] ?? '' ),
			'status'          => (string) ( $row['status'] ?? '' ),
			'phase'           => $phase,
			'verified'        => false,
			'execution_proof' => false,
			'reason'          => $reason,
			'generated_at'    => gmdate( 'c' ),
			'plugin'          => OAI_VERSION,
			'build_id'        => OAI_BUILD_ID,
		);
	}
}
