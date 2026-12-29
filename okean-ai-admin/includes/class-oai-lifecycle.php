<?php
/** Авторские права Андриянов Н.Г. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
class OAI_Lifecycle {
	public static function phase( $status ) {
		$map = array(
			'pending'          => 'awaiting_approval',
			'approved'         => 'approved',
			'applying'         => 'applying',
			'applied'          => 'applied',
			'proved'           => 'proved',
			'rejected'         => 'rejected',
			'apply_failed'     => 'apply_failed',
			'rollback_pending' => 'rollback_pending',
			'rolling_back'     => 'rolling_back',
			'rolled_back'      => 'rolled_back',
			'rollback_failed'  => 'rollback_failed',
			'expired'          => 'expired',
		);
		return $map[ $status ] ?? $status;
	}
	public static function descriptor( $type, $target, $before, $meta = array() ) {
		$exists = array_key_exists( 'before_exists', $meta ) ? (bool) $meta['before_exists'] : true;
		if ( 'elementor_page_create' === $type ) {
			return array(
				'action'              => 'delete_created_object',
				'post_id'             => absint( $meta['preview_page_id'] ?? 0 ),
				'post_type'           => 'page',
				'created_by_ai_admin' => true,
			);
		}
		if ( 'post_create' === $type ) {
			return array(
				'action'              => 'delete_created_object',
				'post_id'             => absint( $meta['preview_post_id'] ?? 0 ),
				'post_type'           => (string) ( $meta['post_type'] ?? 'post' ),
				'created_by_ai_admin' => true,
			);
		}
		if ( 'media_upload' === $type ) {
			return array(
				'action'              => 'delete_created_attachment',
				'attachment_id'       => absint( $meta['attachment_id'] ?? $target ),
				'created_by_ai_admin' => true,
			);
		}
		if ( 'menu_create' === $type ) {
			return array(
				'action'              => 'delete_created_menu',
				'menu_id'             => absint( $meta['menu_id'] ?? $target ),
				'created_by_ai_admin' => true,
			);
		}
		if ( 'menu_add_item' === $type ) {
			return array(
				'action'              => 'delete_created_menu_item',
				'item_id'             => absint( $meta['item_id'] ?? $target ),
				'created_by_ai_admin' => true,
			);
		}
		if ( 'woocommerce_product_create' === $type ) {
			return array(
				'action'              => 'delete_created_product',
				'product_id'          => absint( $meta['product_id'] ?? $target ),
				'created_by_ai_admin' => true,
			);
		}
		if ( 'woocommerce_coupon' === $type && strpos( (string) $target, 'new:' ) === 0 ) {
			return array(
				'action'              => 'delete_created_coupon',
				'coupon_id'           => absint( $meta['coupon_id'] ?? 0 ),
				'code'                => substr( (string) $target, 4 ),
				'created_by_ai_admin' => true,
			);
		}
		if ( 'file_write' === $type || 'theme_file_write' === $type || 'workspace_file_write' === $type ) {
			return array(
				'action'        => $exists ? 'restore_file' : 'delete_created_file',
				'target'        => $target,
				'before_exists' => $exists,
				'before_sha256' => hash( 'sha256', (string) $before ),
			);
		}
		if ( 'woodmart_theme_setting' === $type ) {
			return array(
				'action'       => 'restore_native_theme_setting',
				'target'       => $target,
				'layer'        => 'base',
				'base_existed' => ! empty( $before['base_exists'] ),
			);
		}
		if ( 'option_update' === $type && ! $exists ) {
			return array(
				'action' => 'delete_option',
				'target' => $target,
			);
		}
		return array(
			'action' => 'restore_snapshot',
			'type'   => $type,
			'target' => $target,
		);
	}
	public static function decorate( $row ) {
		if ( ! $row ) {
			return $row;
		} $meta = $row['meta_data'] ?? array();
		if ( is_string( $meta ) ) {
			$meta = json_decode( $meta, true );
		} if ( ! is_array( $meta ) ) {
			$meta = array();
		}
		$row['phase']               = self::phase( (string) $row['status'] );
		$row['rollback_available']  = ! empty( $meta['rollback_descriptor'] );
		$row['rollback_descriptor'] = $meta['rollback_descriptor'] ?? null;
		$row['proof_hash']          = null;
		$row['proof_integrity']     = 'not_recorded';
		$proof                      = class_exists( 'OAI_Proof' ) ? OAI_Proof::stored( $row ) : null;
		if ( is_array( $proof ) ) {
			if ( ( $proof['proof_kind'] ?? '' ) === 'execution' ) {
				$row['proof_hash']      = $proof['hash'];
				$row['proof_integrity'] = 'historical_receipt_valid';} else {
						// Public ledger projection only; never rewrite the saved proof bytes.
						$row['proof_integrity'] = 'unavailable';
							$row['proof']       = wp_json_encode( $proof, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
				}
		}
		return $row;
	}
}
