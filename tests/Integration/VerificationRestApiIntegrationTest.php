<?php
/**
 * WordPress REST API (`wpig/v1`) integration tests (Phase P03-B).
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment,Generic.Strings.UnnecessaryStringConcat

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use WP_REST_Request;
use WP_REST_Server;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Contracts\KeyProviderInterface;
use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Privacy\ConsentRepository;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\ProviderRegistry;
use WPIG\Providers\SecureHttpClient;
use WPIG\Rest\VerificationRestController;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationService;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\SodiumCrypto;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\SchemaMigrator;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpChallengeService;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationWorkflowResult;
use WPIG\Verification\VerificationWorkflowService;

/**
 * Tests `wpig/v1` REST routes through `WP_REST_Server` against real WordPress + MariaDB.
 */
final class VerificationRestApiIntegrationTest extends TestCase {

	private const AUTHORITY_SECRET = 'wpig-p03b-rest-authority-secret!';
	private const NATIONAL_CODE    = '049' . '9370899';
	private const MOBILE           = '0912' . '3456789';

	private \wpdb $wpdb;
	private int $user_id = 0;

	protected function setUp(): void {
		parent::setUp();
		global $wpdb;
		$this->wpdb = $wpdb;

		( new SchemaMigrator( $this->wpdb ) )->migrate();
		$this->cleanup_tables();

		$existing = get_user_by( 'login', 'wpig_p03b_user' );
		if ( $existing instanceof \WP_User ) {
			wp_delete_user( (int) $existing->ID );
		}
		$uid = wp_insert_user(
			array(
				'user_login' => 'wpig_p03b_user',
				'user_pass'  => wp_generate_password( 16 ),
				'user_email' => 'wpig_p03b_user@example.invalid',
				'role'       => 'subscriber',
			)
		);
		self::assertIsInt( $uid );
		$this->user_id = $uid;
	}

	protected function tearDown(): void {
		wp_set_current_user( 0 );
		$this->cleanup_tables();
		if ( $this->user_id > 0 ) {
			wp_delete_user( $this->user_id );
		}
		parent::tearDown();
	}

	private function cleanup_tables(): void {
		foreach ( SchemaDefinition::get_table_names( $this->wpdb->prefix ) as $table ) {
			$this->wpdb->query( "DELETE FROM `{$table}`" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}
	}

	private function register_controller( ?callable $otp_handler = null ): void {
		$keys = $this->createMock( KeyProviderInterface::class );
		$keys->method( 'get_active_encryption_key_id' )->willReturn( 'k1' );
		$keys->method( 'get_active_hmac_key_id' )->willReturn( 'k1' );
		$keys->method( 'get_active_encryption_key' )->willReturnCallback( static fn(): SensitiveValue => new SensitiveValue( str_repeat( 'a', 32 ) ) );
		$keys->method( 'get_encryption_key' )->willReturnCallback( static fn(): SensitiveValue => new SensitiveValue( str_repeat( 'a', 32 ) ) );
		$keys->method( 'get_encryption_key_ids' )->willReturn( array( 'k1' ) );
		$keys->method( 'get_active_hmac_key' )->willReturnCallback( static fn(): SensitiveValue => new SensitiveValue( str_repeat( 'b', 32 ) ) );
		$keys->method( 'get_hmac_key' )->willReturnCallback( static fn(): SensitiveValue => new SensitiveValue( str_repeat( 'b', 32 ) ) );

		$crypto        = new SodiumCrypto( $keys );
		$fingerprinter = new IdentityFingerprinter( $crypto );
		$audit_service = new AuditService( new AuditRepository( $this->wpdb ) );
		$profile_repo  = new ProfileRepository( $this->wpdb, $crypto, $keys );
		$consent_repo  = new ConsentRepository( $this->wpdb );
		$auth_context  = AuthenticationContext::wordpress_request();
		$auth_service  = new AuthorizationService();
		$boundary      = new ProfileAccessBoundary( $profile_repo, $auth_service, self::AUTHORITY_SECRET, null, $audit_service );

		$sms_provider = new class( $otp_handler ) implements OtpDeliveryProviderInterface {
			/** @var callable|null */
			private $handler;
			public function __construct( ?callable $handler ) {
				$this->handler = $handler;
			}
			public function get_provider_slug(): string {
				return 'api_ir';
			}
			public function get_provider_display_name(): string {
				return 'Fake SMS';
			}
			public function is_configured(): bool {
				return true;
			}
			public function deliver_otp( OtpDeliveryRequest $request ): OtpDeliveryResult {
				if ( null !== $this->handler ) {
					return ( $this->handler )( $request );
				}
				return OtpDeliveryResult::delivered( 'api_ir', $request->correlation_id );
			}
		};

		$evidence_repo = new VerificationEvidenceRepository( $this->wpdb );
		$otp_repo      = new OtpChallengeRepository( $this->wpdb, $fingerprinter, $keys );
		$otp_service   = new OtpChallengeService(
			$otp_repo,
			$evidence_repo,
			$boundary,
			$sms_provider,
			$fingerprinter,
			null,
			$audit_service
		);

		$settings_repo = new SettingsRepository(
			$auth_service,
			static fn( string $o, mixed $d = false ): mixed => array(
				'default_provider' => 'api_ir',
				'sandbox_mode'     => false,
			)
		);

		$http_client = new SecureHttpClient(
			static fn( string $url, array $args ): array => array(
				'response' => array( 'code' => 200 ),
				'headers'  => array( 'content-type' => 'application/json' ),
				'body'     => '{"success":true,"data":true,"code":0,"message":null}',
			),
			static fn( string $host ): array => array( '93.184.216.34' )
		);

		$registry = new ProviderRegistry(
			$settings_repo,
			new ProviderCredentialResolver(
				static fn( string $name ): ?string => ProviderCredentialResolver::CONST_API_IR_TOKEN === $name ? 'synth_int_api_ir_token_1234567890abcdef' : null,
				static fn( string $name ): ?string => null
			),
			$http_client,
			true
		);

		$workflow = new VerificationWorkflowService(
			$auth_context,
			$auth_service,
			$consent_repo,
			$profile_repo,
			$boundary,
			$otp_service,
			$evidence_repo,
			$registry,
			$audit_service,
			$fingerprinter,
			self::AUTHORITY_SECRET,
			900
		);

		$profile_repo->create_profile( $this->user_id, self::NATIONAL_CODE, self::MOBILE, '1370/01/01', 'Ali' );

		$controller  = new VerificationRestController( $workflow, $consent_repo, $settings_repo, $registry );
		$override_cb = static function () use ( $controller ): void {
			$controller->register_routes( true );
		};
		add_action( 'rest_api_init', $override_cb, 999 );
		do_action( 'rest_api_init' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
		remove_action( 'rest_api_init', $override_cb, 999 );
	}

	public function test_anonymous_request_is_rejected(): void {
		$this->register_controller();
		wp_set_current_user( 0 );

		$request  = new WP_REST_Request( 'GET', '/wpig/v1/me/verification-status' );
		$response = rest_do_request( $request );

		self::assertSame( 401, $response->get_status() );
	}

	public function test_authenticated_end_to_end_rest_workflow_and_no_cache_headers(): void {
		$captured_otp = '';
		$this->register_controller(
			static function ( OtpDeliveryRequest $req ) use ( &$captured_otp ): OtpDeliveryResult {
				$captured_otp = $req->otp_code->reveal();
				return OtpDeliveryResult::delivered( 'api_ir', $req->correlation_id );
			}
		);
		wp_set_current_user( $this->user_id );

		// 1. Capabilities endpoint works and does not leak secrets.
		$cap_res = rest_do_request( new WP_REST_Request( 'GET', '/wpig/v1/verification/capabilities' ) );
		self::assertSame( 200, $cap_res->get_status() );
		self::assertStringContainsString( 'no-store', (string) ( $cap_res->get_headers()['Cache-Control'] ?? '' ) );

		// 2. Record consent.
		$consent_res = rest_do_request( new WP_REST_Request( 'POST', '/wpig/v1/verification/consent' ) );
		self::assertSame( 201, $consent_res->get_status() );

		// 3. Request OTP (never leaks plaintext OTP in response).
		$otp_req_res = rest_do_request( new WP_REST_Request( 'POST', '/wpig/v1/verification/mobile/request-otp' ) );
		self::assertSame( 200, $otp_req_res->get_status() );
		$otp_data = $otp_req_res->get_data();
		self::assertNotSame( '', $captured_otp );
		self::assertArrayNotHasKey( 'otp_code', $otp_data );

		// 4. Verify OTP.
		$verify_req = new WP_REST_Request( 'POST', '/wpig/v1/verification/mobile/verify-otp' );
		$verify_req->set_param( 'challenge_id', (int) $otp_data['challenge_id'] );
		$verify_req->set_param( 'otp_code', $captured_otp );
		$verify_res = rest_do_request( $verify_req );
		self::assertSame( 200, $verify_res->get_status() );
		self::assertTrue( $verify_res->get_data()['verified'] );

		// 5. Verify identity via Shahkar + atomic binding.
		$id_req = new WP_REST_Request( 'POST', '/wpig/v1/verification/identity/verify' );
		$id_req->set_param( 'national_code', self::NATIONAL_CODE );
		$id_req->set_param( 'mobile', self::MOBILE );
		$id_res = rest_do_request( $id_req );
		self::assertSame( 200, $id_res->get_status() );
		self::assertSame( VerificationWorkflowResult::MILESTONE_IDENTITY_BOUND, $id_res->get_data()['milestone'] );
	}

	public function test_rest_security_boundaries_missing_consent_and_invalid_otp(): void {
		$this->register_controller();
		wp_set_current_user( $this->user_id );

		// Missing consent blocks OTP request.
		$otp_res = rest_do_request( new WP_REST_Request( 'POST', '/wpig/v1/verification/mobile/request-otp' ) );
		self::assertSame( 403, $otp_res->get_status() );

		// Invalid OTP format rejected with 400.
		$verify_req = new WP_REST_Request( 'POST', '/wpig/v1/verification/mobile/verify-otp' );
		$verify_req->set_param( 'challenge_id', 1 );
		$verify_req->set_param( 'otp_code', 'abc' );
		$verify_res = rest_do_request( $verify_req );
		self::assertSame( 400, $verify_res->get_status() );

		// Client-supplied user_id override is ignored; unauthenticated remains 401.
		wp_set_current_user( 0 );
		$override_req = new WP_REST_Request( 'GET', '/wpig/v1/me/verification-status' );
		$override_req->set_param( 'user_id', $this->user_id );
		$override_res = rest_do_request( $override_req );
		self::assertSame( 401, $override_res->get_status() );
	}
}
