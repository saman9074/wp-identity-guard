<?php
/**
 * Optional WooCommerce My Account integration (Phase P03-D).
 *
 * @package WPIG\Integrations\WooCommerce
 */

declare(strict_types=1);

namespace WPIG\Integrations\WooCommerce;

use WPIG\Presentation\VerificationUiController;

/**
 * Integrates WP Identity Guard's self-service verification widget into WooCommerce My Account
 * when WooCommerce is active, without storing identity data in WooCommerce meta or sessions.
 */
final class WooCommerceAccountIntegration {

	public const ENDPOINT_SLUG = 'identity-verification';

	/**
	 * Shared presentation controller.
	 *
	 * @var VerificationUiController
	 */
	private VerificationUiController $ui_controller;

	/**
	 * Construct the WooCommerce integration.
	 *
	 * @param VerificationUiController $ui_controller Shared verification UI controller.
	 */
	public function __construct( VerificationUiController $ui_controller ) {
		$this->ui_controller = $ui_controller;
	}

	/**
	 * Determine whether WooCommerce is active in the current WordPress runtime.
	 */
	public static function is_woocommerce_active(): bool {
		return class_exists( 'WooCommerce' ) || function_exists( 'WC' );
	}

	/**
	 * Register WordPress and WooCommerce hooks when WooCommerce is active.
	 */
	public function register_hooks(): void {
		if ( ! self::is_woocommerce_active() ) {
			return;
		}

		if ( function_exists( 'add_action' ) ) {
			add_action( 'init', array( $this, 'register_endpoint' ) );
			add_action( 'woocommerce_account_' . self::ENDPOINT_SLUG . '_endpoint', array( $this, 'render_endpoint' ) );
		}

		if ( function_exists( 'add_filter' ) ) {
			add_filter( 'query_vars', array( $this, 'add_query_vars' ) );
			add_filter( 'woocommerce_get_query_vars', array( $this, 'add_wc_query_vars' ) );
			add_filter( 'woocommerce_account_menu_items', array( $this, 'add_menu_item' ) );
		}
	}

	/**
	 * Register the `identity-verification` rewrite endpoint.
	 */
	public function register_endpoint(): void {
		if ( function_exists( 'add_rewrite_endpoint' ) && defined( 'EP_ROOT' ) && defined( 'EP_PAGES' ) ) {
			add_rewrite_endpoint( self::ENDPOINT_SLUG, EP_ROOT | EP_PAGES );
		}
	}

	/**
	 * Register `identity-verification` query var.
	 *
	 * @param string[] $vars Existing query vars.
	 * @return string[]
	 */
	public function add_query_vars( array $vars ): array {
		if ( ! in_array( self::ENDPOINT_SLUG, $vars, true ) ) {
			$vars[] = self::ENDPOINT_SLUG;
		}
		return $vars;
	}

	/**
	 * Register `identity-verification` in WooCommerce query vars so My Account routes it cleanly.
	 *
	 * @param array<string, string> $vars Existing WooCommerce query vars.
	 * @return array<string, string>
	 */
	public function add_wc_query_vars( array $vars ): array {
		$vars[ self::ENDPOINT_SLUG ] = self::ENDPOINT_SLUG;
		return $vars;
	}

	/**
	 * Insert the Identity Verification item into WooCommerce My Account navigation.
	 *
	 * @param array<string, string> $items Existing My Account menu items.
	 * @return array<string, string>
	 */
	public function add_menu_item( array $items ): array {
		$label = function_exists( '__' )
			? (string) __( 'Identity Verification', 'wp-identity-guard' )
			: 'Identity Verification';

		$updated  = array();
		$inserted = false;

		foreach ( $items as $key => $value ) {
			if ( 'customer-logout' === $key && ! $inserted ) {
				$updated[ self::ENDPOINT_SLUG ] = $label;
				$inserted                       = true;
			}
			$updated[ $key ] = $value;
		}

		if ( ! $inserted ) {
			$updated[ self::ENDPOINT_SLUG ] = $label;
		}

		return $updated;
	}

	/**
	 * Render the My Account Identity Verification endpoint content using `VerificationUiController`.
	 */
	public function render_endpoint(): void {
		$title = function_exists( '__' )
			? (string) __( 'Identity Verification', 'wp-identity-guard' )
			: 'Identity Verification';

		echo $this->ui_controller->render_widget( $title ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside render_widget().
	}
}
