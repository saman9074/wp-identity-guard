<?php
/**
 * Unit tests for VerificationWorkflowService and SSRF DNS-pinning hardening (Phase P02-D).
 *
 * @package WPIG\Tests\Unit
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment,Generic.Strings.UnnecessaryStringConcat

namespace WPIG\Tests\Unit;

require_once __DIR__ . '/WpdbStub.php';

use PHPUnit\Framework\TestCase;
use RuntimeException;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Contracts\KeyProviderInterface;
use WPIG\Contracts\ShahkarProviderInterface;
use WPIG\Privacy\ConsentRepository;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\ProviderRegistry;
use WPIG\Providers\SecureHttpClient;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\SodiumCrypto;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRepository;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpChallengeService;
use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationWorkflowService;

/**
 * Covers Section 14 unit test scenarios for VerificationWorkflowService and SecureHttpClient.
 */
final class VerificationWorkflowServiceTest extends TestCase {

	private const AUTHORITY_SECRET = 'wpig-test-authority-secret-32-bytes!';
	private const NATIONAL_CODE    = '049' . '9370899';
	private const MOBILE           = '0912' . '3456789';

	private function make_key_provider(): KeyProviderInterface {
		$provider = $this->createMock( KeyProviderInterface::class );
		$provider->method( 'get_active_encryption_key_id' )->willReturn( 'k1' );
		$provider->method( 'get_active_encryption_key' )->willReturn( new SensitiveValue( str_repeat( 'a', 32 ) ) );
		$provider->method( 'get_encryption_key' )->willReturn( new SensitiveValue( str_repeat( 'a', 32 ) ) );
		$provider->method( 'get_encryption_key_ids' )->willReturn( array( 'k1' ) );
		$provider->method( 'get_hmac_key' )->willReturn( new SensitiveValue( str_repeat( 'b', 32 ) ) );
		return $provider;
	}

	private function make_crypto(): SodiumCrypto {
		return new SodiumCrypto( $this->make_key_provider() );
	}

	private function make_fingerprinter(): IdentityFingerprinter {
		return new IdentityFingerprinter( $this->make_crypto() );
	}

	private function make_shahkar_provider( callable $handler, bool $configured = true ): ShahkarProviderInterface {
		return new class( $handler, $configured ) implements ShahkarProviderInterface {
			/** @var callable */
			private $handler;
			private bool $configured;
			public function __construct( callable $handler, bool $configured ) {
				$this->handler    = $handler;
				$this->configured = $configured;
			}
			public function get_provider_slug(): string {
				return 'api_ir';
			}
			public function get_provider_display_name(): string {
				return 'API.ir (Fake)';
			}
			public function is_configured(): bool {
				return $this->configured;
			}
			public function match_mobile_and_national_code( ShahkarMatchRequest $request ): ShahkarMatchResult {
				return ( $this->handler )( $request );
			}
		};
	}

	private function make_wpdb(): \wpdb {
		return new class() extends \wpdb {
			public function __construct() {}
		};
	}

	private function make_workflow_service( ?\wpdb $wpdb = null, ?ShahkarProviderInterface $shahkar_provider = null ): VerificationWorkflowService {
		$wpdb   = $wpdb ?? $this->make_wpdb();
		$keys   = $this->make_key_provider();
		$crypto = new SodiumCrypto( $keys );
		$fp     = new IdentityFingerprinter( $crypto );

		$auth_context = AuthenticationContext::internal_service( 10 );

		$auth_service = new AuthorizationService(
			static fn( int $user_id, string $cap ): bool => true,
			static fn( int $user_id, int $blog_id ): bool => true
		);

		$consent_repo  = new ConsentRepository( $wpdb );
		$profile_repo  = new ProfileRepository( $wpdb, $crypto, $keys );
		$audit_service = new AuditService( new AuditRepository( $wpdb ) );
		$boundary      = new ProfileAccessBoundary(
			$profile_repo,
			$auth_service,
			self::AUTHORITY_SECRET,
			null,
			$audit_service
		);

		$evidence_repo = new VerificationEvidenceRepository( $wpdb );
		$otp_service   = new OtpChallengeService(
			new OtpChallengeRepository( $wpdb, $fp, $keys ),
			$evidence_repo,
			$boundary,
			$this->createMock( \WPIG\Contracts\OtpDeliveryProviderInterface::class ),
			$fp,
			null,
			$audit_service
		);
		$settings_repo = new SettingsRepository( $auth_service );

		$provider = $shahkar_provider ?? $this->make_shahkar_provider(
			static fn( ShahkarMatchRequest $req ): ShahkarMatchResult => ShahkarMatchResult::matched( 'api_ir', $req->correlation_id )
		);

		$provider_registry = new ProviderRegistry(
			$settings_repo,
			new ProviderCredentialResolver( static fn( string $name ): ?string => null )
		);

		return new VerificationWorkflowService(
			$auth_context,
			$auth_service,
			$consent_repo,
			$profile_repo,
			$boundary,
			$otp_service,
			$evidence_repo,
			$provider_registry,
			$audit_service,
			$fp,
			self::AUTHORITY_SECRET,
			900,
			static fn(): int => (int) strtotime( '2026-12-06 12:00:00 UTC' )
		);
	}

	public function test_fails_when_consent_is_missing(): void {
		$service = $this->make_workflow_service();

		$this->expectException( AuthorizationException::class );
		$service->execute_shahkar_verification( self::NATIONAL_CODE, self::MOBILE );
	}

	public function test_refuses_http_inside_open_database_transaction(): void {
		$wpdb = $this->make_wpdb();
		DatabaseTransactionManager::run(
			$wpdb,
			function () use ( $wpdb ): void {
				$service = $this->make_workflow_service( $wpdb );
				$this->expectException( RuntimeException::class );
				$this->expectExceptionMessage( 'WPIG_WORKFLOW_HTTP_INSIDE_DB_TRANSACTION' );
				$service->execute_shahkar_verification( self::NATIONAL_CODE, self::MOBILE );
			}
		);
	}

	public function test_secure_http_client_rejects_dns_rebinding_private_ip(): void {
		$client = new SecureHttpClient(
			static fn( string $url, array $args ): array => array(),
			static fn( string $host ): array => array( '127.0.0.1' )
		);

		$response = $client->post_json(
			'https://s.api.ir/api/sw1/Shahkar',
			new SensitiveValue( str_repeat( 't', 32 ) ),
			array( 'mobile' => self::MOBILE ),
			'api_ir'
		);

		self::assertFalse( $response->transport_ok );
		self::assertSame( VerificationFailureCategory::PROVIDER_UNAVAILABLE, $response->failure_category );
	}
}
