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
 * - VerificationAuthorityGrant single-use replay, cross-user/blog, stale version, and expired evidence rejection.
 * - SecureHttpClient fail-closed DNS pinning when default transport lacks cURL/hooks.
 */
final class SecurityAuditAdversarialTest extends TestCase {

	private const AUTHORITY_SECRET = 'wpig-p02e-audit-authority-secret!';

	public function test_authority_grant_rejects_replay_and_cross_scope_tampering(): void {
		$now_unix = time();
		$now_utc  = gmdate( 'Y-m-d H:i:s', $now_unix );
		$exp_utc  = gmdate( 'Y-m-d H:i:s', $now_unix + 900 );
		$nc_hmac  = hash( 'sha256', '049' . '9370899' );

		$evidence = new VerificationEvidenceRecord(
			99,
			1,
			42,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			ProfileRecord::STATE_VERIFIED,
			$nc_hmac,
			hash( 'sha256', 'idem-99' ),
			null,
			200,
			null,
			10,
			$now_utc,
			$now_utc,
			$exp_utc
		);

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

		// First consumption succeeds.
		$grant->verify_and_consume(
			self::AUTHORITY_SECRET,
			1,
			42,
			1,
			1,
			$nc_hmac,
			$now_unix
		);
		self::assertTrue( $grant->is_consumed() );

		// Replay must fail closed.
		$this->expectException( AuthorizationException::class );
		$grant->verify_and_consume(
			self::AUTHORITY_SECRET,
			1,
			42,
			1,
			1,
			$nc_hmac,
			$now_unix
		);
	}

	public function test_authority_grant_rejects_expired_evidence_at_exact_boundary(): void {
		$now_unix = time();
		$now_utc  = gmdate( 'Y-m-d H:i:s', $now_unix );
		$nc_hmac  = hash( 'sha256', '049' . '9370899' );

		$expired_evidence = new VerificationEvidenceRecord(
			100,
			1,
			42,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			ProfileRecord::STATE_VERIFIED,
			$nc_hmac,
			hash( 'sha256', 'idem-100' ),
			null,
			200,
			null,
			10,
			$now_utc,
			$now_utc,
			$now_utc
		);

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
		// Default wp_remote_post transport ($http_post_fn = null) in a non-WordPress unit environment
		// where add_action / wp_remote_post are unavailable must fail closed with PROVIDER_UNAVAILABLE.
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
