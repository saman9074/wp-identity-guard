<?php
/**
 * WordPress integration tests for WooCommerceAccountIntegration (Phase P03-D).
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use WPIG\Integrations\WooCommerce\WooCommerceAccountIntegration;
use WPIG\Presentation\VerificationUiController;

/**
 * Verifies optional WooCommerce My Account integration, menu ordering, endpoint rendering, and privacy.
 */
final class WooCommerceAccountIntegrationTest extends TestCase {

	private int $user_id = 0;

	protected function setUp(): void {
		parent::setUp();
		$existing = get_user_by( 'login', 'wpig_p03d_wc_user' );
		if ( $existing instanceof \WP_User ) {
			wp_delete_user( (int) $existing->ID );
		}
		$uid = wp_insert_user(
			array(
				'user_login' => 'wpig_p03d_wc_user',
				'user_pass'  => wp_generate_password( 16 ),
				'user_email' => 'wpig_p03d_wc_user@example.invalid',
				'role'       => 'subscriber',
			)
		);
		self::assertIsInt( $uid );
		$this->user_id = $uid;
	}

	protected function tearDown(): void {
		wp_set_current_user( 0 );
		if ( $this->user_id > 0 ) {
			wp_delete_user( $this->user_id );
		}
		parent::tearDown();
	}

	public function test_optional_dependency_and_my_account_menu_and_endpoint_rendering(): void {
		$ui = new VerificationUiController();
		$wc = new WooCommerceAccountIntegration( $ui );

		// When WooCommerce is not installed, register_hooks() exits cleanly without fatal errors.
		$wc->register_hooks();

		// Menu item is inserted before customer-logout.
		$items = $wc->add_menu_item(
			array(
				'dashboard'       => 'Dashboard',
				'orders'          => 'Orders',
				'customer-logout' => 'Logout',
			)
		);
		self::assertSame(
			array( 'dashboard', 'orders', WooCommerceAccountIntegration::ENDPOINT_SLUG, 'customer-logout' ),
			array_keys( $items )
		);

		// Query var is registered.
		$vars = $wc->add_query_vars( array( 'orders' ) );
		self::assertContains( WooCommerceAccountIntegration::ENDPOINT_SLUG, $vars );

		// Anonymous visitor sees login prompt, no verification form.
		wp_set_current_user( 0 );
		ob_start();
		$wc->render_endpoint();
		$anon_html = (string) ob_get_clean();
		self::assertStringContainsString( 'Please log in to verify your identity.', $anon_html );
		self::assertStringNotContainsString( 'data-wpig-action="verify-identity"', $anon_html );

		// Authenticated customer sees shared verification widget.
		wp_set_current_user( $this->user_id );
		ob_start();
		$wc->render_endpoint();
		$auth_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-wpig-action="verify-identity"', $auth_html );
	}
}
