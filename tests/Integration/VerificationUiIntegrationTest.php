<?php
/**
 * WordPress integration tests for VerificationUiController (Phase P03-C).
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use WP_Block_Type_Registry;
use WPIG\Presentation\VerificationUiController;

/**
 * Verifies shortcode, Gutenberg block, WordPress profile integration, asset enqueueing, and escaping.
 */
final class VerificationUiIntegrationTest extends TestCase {

	private int $user_id = 0;

	protected function setUp(): void {
		parent::setUp();
		$existing = get_user_by( 'login', 'wpig_p03c_user' );
		if ( $existing instanceof \WP_User ) {
			wp_delete_user( (int) $existing->ID );
		}
		$uid = wp_insert_user(
			array(
				'user_login' => 'wpig_p03c_user',
				'user_pass'  => wp_generate_password( 16 ),
				'user_email' => 'wpig_p03c_user@example.invalid',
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

	public function test_shortcode_and_block_are_registered_and_render_safely(): void {
		self::assertTrue( shortcode_exists( VerificationUiController::SHORTCODE_TAG ) );
		self::assertTrue( WP_Block_Type_Registry::get_instance()->is_registered( VerificationUiController::BLOCK_NAME ) );

		// Anonymous visitor sees login prompt, no verification form inputs.
		wp_set_current_user( 0 );
		$anon_html = do_shortcode( '[' . VerificationUiController::SHORTCODE_TAG . ' title="<script>alert(1)</script>"]' );
		self::assertStringContainsString( 'Please log in to verify your identity.', $anon_html );
		self::assertStringNotContainsString( '<script>alert(1)</script>', $anon_html );
		self::assertStringNotContainsString( 'data-wpig-action="verify-identity"', $anon_html );

		// Authenticated user sees form, unique IDs across multiple instances, and enqueued assets.
		wp_set_current_user( $this->user_id );
		$html1 = do_shortcode( '[' . VerificationUiController::SHORTCODE_TAG . ']' );
		$html2 = render_block( array( 'blockName' => VerificationUiController::BLOCK_NAME ) );

		self::assertStringContainsString( 'data-wpig-action="consent"', $html1 );
		self::assertStringContainsString( 'data-wpig-action="verify-identity"', $html2 );
		self::assertNotSame( $html1, $html2 );
		self::assertTrue( wp_style_is( VerificationUiController::ASSET_HANDLE, 'enqueued' ) );
		self::assertTrue( wp_script_is( VerificationUiController::ASSET_HANDLE, 'enqueued' ) );
	}

	public function test_profile_section_prevents_impersonation_of_other_users(): void {
		$ui   = new VerificationUiController();
		$user = get_user_by( 'id', $this->user_id );
		self::assertInstanceOf( \WP_User::class, $user );

		// Another user (e.g. admin) viewing this profile cannot impersonate self-service verification.
		wp_set_current_user( 1 );
		ob_start();
		$ui->render_profile_section( $user );
		$other_html = (string) ob_get_clean();
		self::assertStringContainsString( 'cannot impersonate', $other_html );
		self::assertStringNotContainsString( 'data-wpig-action="verify-identity"', $other_html );

		// Own profile renders self-service widget.
		wp_set_current_user( $this->user_id );
		ob_start();
		$ui->render_profile_section( $user );
		$own_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-wpig-action="verify-identity"', $own_html );
	}
}
