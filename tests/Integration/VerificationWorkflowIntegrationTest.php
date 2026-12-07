<?php
/**
 * WordPress + MariaDB integration tests for VerificationWorkflowService (Phase P02-D).
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment,Generic.Strings.UnnecessaryStringConcat

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Contracts\ShahkarProviderInterface;
use WPIG\Privacy\ConsentRecord;
use WPIG\Privacy\ConsentRepository;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\ProviderRegistry;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\StaticKeyProvider;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\SchemaMigrator;
use WPIG\Storage\StorageException;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpChallengeService;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationWorkflowResult;
use WPIG\Verification\VerificationWorkflowService;

/**
 * Real WordPress/MariaDB integration tests for the P02-D verification workflow.
 */
final class VerificationWorkflowIntegrationTest extends TestCase {

	private const AUTHORITY_SECRET = 'wpig-integration-authority-secret!';
	private const NATIONAL_CODE    = '049' . '9370899';
	private const MOBILE           = '0912' . '3456789';

	private \wpdb $wpdb;
	private int $user_id_a = 0;
	private int $user_id_b = 0;
	private int $now_unix;

	protected function setUp(): void {
		parent::setUp();
		global $wpdb;
		$this->wpdb     = $wpdb;
		$this->now_unix = time();

		$migrator = new SchemaMigrator( $this->wpdb );
		$migrator->migrate();

		$this->cleanup_tables();

		$this->user_id_a = $this->create_wp_user( 'wpig_p02d_a' );
		$this->user_id_b = $this->create_wp_user( 'wpig_p02d_b' );
	}

	protected function tearDown(): void {
		$this->cleanup_tables();
		if ( $this->user_id_a > 0 ) {
			wp_delete_user( $this->user_id_a );
		}
		if ( $this->user_id_b > 0 ) {
			wp_delete_user( $this->user_id_b );
		}
		parent::tearDown();
	}

	private function cleanup_tables(): void {
		foreach ( SchemaDefinition::get_table_names( $this->wpdb->prefix ) as $table ) {
			$this->wpdb->query( "DELETE FROM `{$table}`" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}
	}

	private function create_wp_user( string $login ): int {
		$existing = get_user_by( 'login', $login );
		if ( $existing instanceof \WP_User ) {
			wp_delete_user( (int) $existing->ID );
		}
		$user_id = wp_insert_user(
			array(
				'user_login' => $login,
				'user_pass'  => wp_generate_password( 16 ),
				'user_email' => $login . '@example.invalid',
				'role'       => 'subscriber',
			)
		);
		self::assertIsInt( $user_id );
		return $user_id;
	}

	private function make_key_provider(): \WPIG\Contracts\KeyProviderInterface {
		$provider = $this->createMock( \WPIG\Contracts\KeyProviderInterface::class );
		$provider->method( 'get_active_encryption_key_id' )->willReturn( 'k1' );
		$provider->method( 'get_active_encryption_key' )->willReturnCallback( static fn(): \WPIG\Security\SensitiveValue => new \WPIG\Security\SensitiveValue( str_repeat( 'a', 32 ) ) );
		$provider->method( 'get_encryption_key' )->willReturnCallback( static fn(): \WPIG\Security\SensitiveValue => new \WPIG\Security\SensitiveValue( str_repeat( 'a', 32 ) ) );
		$provider->method( 'get_encryption_key_ids' )->willReturn( array( 'k1' ) );
		$provider->method( 'get_active_hmac_key_id' )->willReturn( 'k1' );
		$provider->method( 'get_active_hmac_key' )->willReturnCallback( static fn(): \WPIG\Security\SensitiveValue => new \WPIG\Security\SensitiveValue( str_repeat( 'b', 32 ) ) );
		$provider->method( 'get_hmac_key' )->willReturnCallback( static fn(): \WPIG\Security\SensitiveValue => new \WPIG\Security\SensitiveValue( str_repeat( 'b', 32 ) ) );
		return $provider;
	}

	private function make_workflow(
		int $actor_user_id,
		?callable $shahkar_handler = null,
		?callable $otp_handler = null,
		bool $shahkar_configured = true,
		string $active_provider = 'api_ir',
		int $blog_id = 1
	): VerificationWorkflowService {
		wp_set_current_user( $actor_user_id );
		$keys          = $this->make_key_provider();
		$crypto        = new SodiumCrypto( $keys );
		$fingerprinter = new IdentityFingerprinter( $crypto );
		$audit_repo    = new AuditRepository( $this->wpdb );
		$audit_service = new AuditService( $audit_repo );
		$profile_repo  = new ProfileRepository( $this->wpdb, $crypto, $keys );
		$consent_repo  = new ConsentRepository( $this->wpdb );
		$auth_context  = AuthenticationContext::internal_service( $actor_user_id );
		$auth_service  = new AuthorizationService();
		$boundary      = new ProfileAccessBoundary(
			$profile_repo,
			$auth_service,
			self::AUTHORITY_SECRET,
			null,
			$audit_service
		);

		$sms_provider = new class( $otp_handler, $active_provider ) implements OtpDeliveryProviderInterface {
			/** @var callable|null */
			private $handler;
			private string $slug;
			public function __construct( ?callable $handler, string $slug ) {
				$this->handler = $handler;
				$this->slug    = $slug;
			}
			public function get_provider_slug(): string {
				return $this->slug;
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
				return OtpDeliveryResult::delivered( $this->slug, $request->correlation_id );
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
			$audit_service,
			fn(): string => gmdate( 'Y-m-d H:i:s', $this->now_unix )
		);

		$settings_repo = new SettingsRepository(
			$auth_service,
			static fn( string $option, mixed $default_val = false ): mixed => array(
				'default_provider' => $active_provider,
				'sandbox_mode'     => false,
			)
		);

		$shahkar_provider = new class( $shahkar_handler, $shahkar_configured, $active_provider ) implements ShahkarProviderInterface {
			/** @var callable|null */
			private $handler;
			private bool $configured;
			private string $slug;
			public function __construct( ?callable $handler, bool $configured, string $slug ) {
				$this->handler    = $handler;
				$this->configured = $configured;
				$this->slug       = $slug;
			}
			public function get_provider_slug(): string {
				return $this->slug;
			}
			public function get_provider_display_name(): string {
				return 'Fake Shahkar';
			}
			public function is_configured(): bool {
				return $this->configured;
			}
			public function match_mobile_and_national_code( ShahkarMatchRequest $request ): ShahkarMatchResult {
				if ( null !== $this->handler ) {
					return ( $this->handler )( $request );
				}
				return ShahkarMatchResult::matched( $this->slug, $request->correlation_id );
			}
		};

		$http_fn = static function ( string $url, array $args ) use ( $shahkar_handler ): array {
			if ( null !== $shahkar_handler ) {
				$res = $shahkar_handler( $url, $args );
				if ( is_array( $res ) ) {
					return $res;
				}
			}
			return array(
				'response' => array( 'code' => 200 ),
				'headers'  => array( 'content-type' => 'application/json' ),
				'body'     => '{"success":true,"data":true,"code":0,"message":null}',
			);
		};

		$http_client = new \WPIG\Providers\SecureHttpClient(
			$http_fn,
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

		return new VerificationWorkflowService(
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
			900,
			fn(): int => $this->now_unix
		);
	}

	private function seed_profile_and_consent( int $user_id, string $national_code = self::NATIONAL_CODE, string $mobile = self::MOBILE ): void {
		$keys          = $this->make_key_provider();
		$crypto        = new SodiumCrypto( $keys );
		$fingerprinter = new IdentityFingerprinter( $crypto );
		$profile_repo  = new ProfileRepository( $this->wpdb, $crypto, $keys );
		$consent_repo  = new ConsentRepository( $this->wpdb );

		$consent_repo->record_consent( $user_id, '1.0', hash( 'sha256', 'terms' ), array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION ) );
		$profile_repo->create_profile( $user_id, $national_code, $mobile, '1370/01/01', 'Ali' );
	}

	public function test_end_to_end_otp_shahkar_and_identity_binding_succeeds(): void {
		$this->seed_profile_and_consent( $this->user_id_a );

		$captured_otp = '';
		$workflow     = $this->make_workflow(
			$this->user_id_a,
			null,
			static function ( OtpDeliveryRequest $req ) use ( &$captured_otp ): OtpDeliveryResult {
				$captured_otp = $req->otp_code->reveal();
				return OtpDeliveryResult::delivered( 'api_ir', $req->correlation_id );
			}
		);

		self::assertSame( VerificationWorkflowResult::MILESTONE_UNVERIFIED, $workflow->get_workflow_state() );

		$issued = $workflow->request_mobile_otp( '203.0.113.10' );
		self::assertTrue( $issued['delivery_result']->is_delivered() );
		self::assertNotSame( '', $captured_otp );

		$otp_result = $workflow->verify_mobile_otp( (int) $issued['challenge']->id, $captured_otp );
		self::assertTrue( $otp_result['verified'] );
		self::assertSame( VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED, $workflow->get_workflow_state() );

		$bind_result = $workflow->verify_shahkar_and_bind( self::NATIONAL_CODE, self::MOBILE );
		self::assertTrue( $bind_result->success );
		self::assertSame( VerificationWorkflowResult::MILESTONE_IDENTITY_BOUND, $bind_result->milestone );
		self::assertSame( ProfileRecord::BINDING_BOUND, $bind_result->profile?->binding_state );
		self::assertSame( VerificationWorkflowResult::MILESTONE_IDENTITY_BOUND, $workflow->get_workflow_state() );
	}

	public function test_shahkar_mismatch_records_failed_evidence_and_does_not_bind(): void {
		$this->seed_profile_and_consent( $this->user_id_a );
		$captured_otp = '';
		$workflow     = $this->make_workflow(
			$this->user_id_a,
			static fn( string $url, array $args ): array => array(
				'response' => array( 'code' => 200 ),
				'headers'  => array( 'content-type' => 'application/json' ),
				'body'     => '{"success":true,"data":false,"code":0,"message":null}',
			),
			static function ( OtpDeliveryRequest $req ) use ( &$captured_otp ): OtpDeliveryResult {
				$captured_otp = $req->otp_code->reveal();
				return OtpDeliveryResult::delivered( 'api_ir', $req->correlation_id );
			}
		);

		$issued = $workflow->request_mobile_otp();
		$workflow->verify_mobile_otp( (int) $issued['challenge']->id, $captured_otp );

		$result = $workflow->verify_shahkar_and_bind( self::NATIONAL_CODE, self::MOBILE );
		self::assertFalse( $result->success );
		self::assertSame( 'WPIG_WORKFLOW_SHAHKAR_MISMATCH', $result->error_code );
		self::assertSame( VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED, $workflow->get_workflow_state() );
	}

	public function test_withdrawn_consent_blocks_binding(): void {
		$this->seed_profile_and_consent( $this->user_id_a );
		$captured_otp = '';
		$workflow     = $this->make_workflow(
			$this->user_id_a,
			null,
			static function ( OtpDeliveryRequest $req ) use ( &$captured_otp ): OtpDeliveryResult {
				$captured_otp = $req->otp_code->reveal();
				return OtpDeliveryResult::delivered( 'api_ir', $req->correlation_id );
			}
		);

		$issued = $workflow->request_mobile_otp();
		$workflow->verify_mobile_otp( (int) $issued['challenge']->id, $captured_otp );

		$consent_repo = new ConsentRepository( $this->wpdb );
		$consent_repo->withdraw_consent( $this->user_id_a );

		$this->expectException( AuthorizationException::class );
		$workflow->verify_shahkar_and_bind( self::NATIONAL_CODE, self::MOBILE );
	}

	public function test_duplicate_national_code_binding_across_accounts_is_rejected(): void {
		$this->seed_profile_and_consent( $this->user_id_a, self::NATIONAL_CODE, self::MOBILE );
		$this->seed_profile_and_consent( $this->user_id_b, self::NATIONAL_CODE, '0912' . '9998877' );

		$otp_a      = '';
		$workflow_a = $this->make_workflow(
			$this->user_id_a,
			null,
			static function ( OtpDeliveryRequest $req ) use ( &$otp_a ): OtpDeliveryResult {
				$otp_a = $req->otp_code->reveal();
				return OtpDeliveryResult::delivered( 'api_ir', $req->correlation_id );
			}
		);
		$issued_a   = $workflow_a->request_mobile_otp();
		$workflow_a->verify_mobile_otp( (int) $issued_a['challenge']->id, $otp_a );
		$bound_a = $workflow_a->verify_shahkar_and_bind( self::NATIONAL_CODE, self::MOBILE );
		self::assertTrue( $bound_a->success );

		$otp_b      = '';
		$workflow_b = $this->make_workflow(
			$this->user_id_b,
			null,
			static function ( OtpDeliveryRequest $req ) use ( &$otp_b ): OtpDeliveryResult {
				$otp_b = $req->otp_code->reveal();
				return OtpDeliveryResult::delivered( 'api_ir', $req->correlation_id );
			}
		);
		$issued_b   = $workflow_b->request_mobile_otp();
		$workflow_b->verify_mobile_otp( (int) $issued_b['challenge']->id, $otp_b );

		$this->expectException( StorageException::class );
		$workflow_b->verify_shahkar_and_bind( self::NATIONAL_CODE, '0912' . '9998877' );
	}
}
