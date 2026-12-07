<?php
/**
 * Adversarial security audit tests for Phase P02-E.
 *
 * @package WPIG\Tests\Unit
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment,Generic.Strings.UnnecessaryStringConcat

namespace WPIG\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WPIG\Providers\SecureHttpClient;
use WPIG\Security\AuthorizationException;
use WPIG\Security\SensitiveValue;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Storage\ProfileRecord;
use WPIG\Verification\VerificationEvidenceRecord;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationOperation;

/**
 * Covers P02-E adversarial security scenarios:
 * - VerificationAuthorityGrant single-use replay, cross-user, cross-blog, evidence substitution,
 *   seal tampering, and expired evidence rejection.
 * - SecureHttpClient fail-closed DNS pinning when default transport lacks cURL/hooks.
 */
final class SecurityAuditAdversarialTest extends TestCase {

	private const AUTHORITY_SECRET = 'wpig-p02e-audit-authority-secret!';

	private function make_verified_evidence( int $id, int $blog_id, int $user_id, string $nc_hmac, string $now_utc, string $exp_utc ): VerificationEvidenceRecord {
		return new VerificationEvidenceRecord(
			$id,
			$blog_id,
			$user_id,
			1,
			1,
			1,
			$nc_hmac,
			hash( 'sha256', 'idem-' . $id ),
			VerificationOperation::SHAHKAR,
			'api_ir',
			ProfileRecord::STATE_VERIFIED,
			null,
			200,
			'ref-' . $id,
			10,
			$now_utc,
			$now_utc,
			$exp_utc
		);
	}

	public function test_authority_grant_rejects_replay_and_cross_scope_tampering(): void {
		$now_unix = time();
		$now_utc  = gmdate( 'Y-m-d H:i:s', $now_unix );
		$exp_utc  = gmdate( 'Y-m-d H:i:s', $now_unix + 900 );
		$nc_hmac  = hash( 'sha256', '049' . '9370899' );

		$evidence = $this->make_verified_evidence( 99, 1, 42, $nc_hmac, $now_utc, $exp_utc );

		$grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			self::AUTHORITY_SECRET,
			$evidence,
			1,
			42,
			1,
			1,
			$nc_hmac,
			$now_utc,
			60,
			$now_unix
		);

		// 1. Cross-user isolation: another user cannot consume the grant.
		try {
			$grant->verify_and_consume( self::AUTHORITY_SECRET, 1, 999, 1, 1, $now_unix );
			self::fail( 'Expected cross-user consumption to fail.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 2. Cross-blog isolation: another blog cannot consume the grant.
		try {
			$grant->verify_and_consume( self::AUTHORITY_SECRET, 2, 42, 1, 1, $now_unix );
			self::fail( 'Expected cross-blog consumption to fail.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 3. Invalid grant seal / wrong authority secret must fail closed.
		try {
			$grant->verify_and_consume( 'wrong-authority-secret-32-bytes!!', 1, 42, 1, 1, $now_unix );
			self::fail( 'Expected invalid grant seal verification to fail.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 4. Substituting another evidence record's national-code HMAC must fail closed at issuance.
		try {
			$other_nc_hmac = hash( 'sha256', '001' . '0000000' );
			VerificationAuthorityGrant::issue_from_verified_evidence(
				self::AUTHORITY_SECRET,
				$evidence,
				1,
				42,
				1,
				1,
				$other_nc_hmac,
				$now_utc,
				60,
				$now_unix
			);
			self::fail( 'Expected evidence substitution to fail.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 5. Valid first consumption succeeds, and replay is rejected.
		$grant->verify_and_consume( self::AUTHORITY_SECRET, 1, 42, 1, 1, $now_unix );
		self::assertTrue( $grant->is_consumed() );

		$this->expectException( AuthorizationException::class );
		$grant->verify_and_consume( self::AUTHORITY_SECRET, 1, 42, 1, 1, $now_unix );
	}

	public function test_authority_grant_rejects_expired_evidence_at_exact_boundary(): void {
		$now_unix = time();
		$now_utc  = gmdate( 'Y-m-d H:i:s', $now_unix );
		$nc_hmac  = hash( 'sha256', '049' . '9370899' );

		$expired_evidence = $this->make_verified_evidence( 100, 1, 42, $nc_hmac, $now_utc, $now_utc );

		$this->expectException( AuthorizationException::class );
		VerificationAuthorityGrant::issue_from_verified_evidence(
			self::AUTHORITY_SECRET,
			$expired_evidence,
			1,
			42,
			1,
			1,
			$nc_hmac,
			$now_utc,
			60,
			$now_unix
		);
	}

	public function test_secure_http_client_fails_closed_when_default_transport_lacks_curl_pinning(): void {
		$client = new SecureHttpClient(
			null,
			static fn( string $host ): array => array( '93.184.216.34' )
		);

		$response = $client->post_json(
			'https://s.api.ir/api/sw1/Shahkar',
			new SensitiveValue( str_repeat( 't', 32 ) ),
			array( 'mobile' => '0912' . '3456789' ),
			'api_ir'
		);

		self::assertFalse( $response->transport_ok );
		self::assertSame( VerificationFailureCategory::PROVIDER_UNAVAILABLE, $response->failure_category );
	}
}
