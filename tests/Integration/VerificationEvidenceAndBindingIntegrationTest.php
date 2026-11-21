<?php
/**
 * Real WordPress + MariaDB integration tests for Phase P02-A:
 * `VerificationEvidenceRepository`, `VerificationStateMachine`, idempotency constraints,
 * in-flight attempt detection, mid-flight version superseding, and `P01-REV-001`
 * trusted identity binding via `VerificationAuthorityGrant::issue_from_verified_evidence()`
 * and `ProfileAccessBoundary::bind_verified_identity_with_evidence()`.
 *
 * Uses strictly synthetic test vectors constructed at runtime.
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use wpdb;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Core\Activator;
use WPIG\Privacy\ConsentRepository;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Security\WordPressKeyProvider;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\StorageException;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationOperation;
use WPIG\Verification\VerificationStateMachine;

/**
 * Verifies P02-A persistence and P01-REV-001 evidence-backed binding against live MariaDB.
 */
final class VerificationEvidenceAndBindingIntegrationTest extends TestCase {

	private const SYNTHETIC_ENC_KEY  = 'hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
	private const SYNTHETIC_HMAC_KEY = 'hex:a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0';

	/**
	 * WordPress database instance.
	 *
	 * @var wpdb
	 */
	private wpdb $wpdb;

	/**
	 * Set up a clean migrated schema before each test.
	 */
	protected function setUp(): void {
		parent::setUp();

		if ( ! isset( $GLOBALS['wpdb'] ) || ! $GLOBALS['wpdb'] instanceof wpdb ) {
			self::markTestSkipped( 'WordPress integration environment ($wpdb) is not loaded.' );
		}

		$this->wpdb = $GLOBALS['wpdb'];
		Activator::run_for_current_site( $this->wpdb );
		$this->truncate_verification_tables();
	}

	/**
	 * Clean up test rows after each test.
	 */
	protected function tearDown(): void {
		if ( isset( $this->wpdb ) ) {
			$this->truncate_verification_tables();
		}
		parent::tearDown();
	}

	/**
	 * Truncate custom tables touched by P02-A integration tests.
	 */
	private function truncate_verification_tables(): void {
		$tables = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		foreach ( array( 'wpig_profiles', 'wpig_verifications', 'wpig_otp_challenges', 'wpig_consents', 'wpig_audit_events' ) as $logical ) {
			$t = $tables[ $logical ];
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$this->wpdb->query( "TRUNCATE TABLE `{$t}`" );
		}
	}

	/**
	 * Build a synthetic 10-digit national code with a valid mod-11 checksum at runtime.
	 *
	 * @param int $seed Seed (`1..999`).
	 */
	private static function synthetic_national_code( int $seed = 1 ): string {
		$prefix9 = str_pad( (string) ( 20000000 + $seed ), 9, '0', STR_PAD_LEFT );
		$sum     = 0;
		for ( $i = 0; $i < 9; $i++ ) {
			$sum += (int) $prefix9[ $i ] * ( 10 - $i );
		}
		$r     = $sum % 11;
		$check = $r < 2 ? $r : ( 11 - $r );
		return $prefix9 . (string) $check;
	}

	/**
	 * Build a synthetic 11-digit Iranian mobile number at runtime.
	 *
	 * @param int $seed Seed (`1..999999`).
	 */
	private static function synthetic_mobile( int $seed = 1 ): string {
		return '0912' . str_pad( (string) $seed, 7, '0', STR_PAD_LEFT );
	}

	/**
	 * Build a configured WordPressKeyProvider.
	 */
	private static function make_key_provider(): WordPressKeyProvider {
		$map = array(
			'WPIG_ENC_KEY'     => self::SYNTHETIC_ENC_KEY,
			'WPIG_ENC_KEY_ID'  => 'k_int_01',
			'WPIG_HMAC_KEY'    => self::SYNTHETIC_HMAC_KEY,
			'WPIG_HMAC_KEY_ID' => 'h_int_01',
		);

		return new WordPressKeyProvider(
			static fn( string $name ): mixed => $map[ $name ] ?? null,
			static fn(): string|false => false
		);
	}

	/**
	 * 1. VerificationEvidenceRepository persists pending attempts, enforces uq_wpig_verifications_idempotency,
	 *    detects in-flight attempts, enforces state machine transitions, and supersedes mid-flight version changes.
	 */
	public function test_real_db_evidence_lifecycle_idempotency_inflight_and_version_supersede(): void {
		$now_utc  = '2026-11-21 10:00:00';
		$repo     = new VerificationEvidenceRepository(
			$this->wpdb,
			static fn(): string => $now_utc,
			static fn(): int => 1
		);
		$kp       = self::make_key_provider();
		$fp       = new IdentityFingerprinter( new SodiumCrypto( $kp ) );
		$nc_hmac  = $fp->fingerprint_national_code( self::synthetic_national_code( 10 ) );
		$corr_id  = AuditService::generate_correlation_id();
		$idem_key = VerificationEvidenceRepository::build_idempotency_key(
			1,
			101,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			$nc_hmac,
			$corr_id
		);

		$pending = $repo->create_pending_attempt(
			101,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			$idem_key,
			$nc_hmac
		);

		self::assertSame( VerificationStateMachine::STATE_PENDING, $pending->state );
		self::assertTrue(
			$repo->has_inflight_attempt(
				VerificationOperation::SHAHKAR,
				$nc_hmac,
				'2026-11-21 09:55:00'
			)
		);

		// Duplicate idempotency_key fails closed.
		try {
			$repo->create_pending_attempt(
				101,
				1,
				1,
				1,
				VerificationOperation::SHAHKAR,
				'api_ir',
				$idem_key,
				$nc_hmac
			);
			self::fail( 'Expected StorageException on duplicate idempotency_key.' );
		} catch ( StorageException $e ) {
			self::assertSame( StorageException::CODE_DATABASE_ERROR, $e->get_safe_code() );
		}

		// Complete attempt as VERIFIED.
		$match_result = ShahkarMatchResult::matched( 'api_ir', $corr_id, 200, 'provider_ref_101', 125 );
		$verified     = $repo->complete_shahkar_attempt(
			$pending->id,
			101,
			$match_result,
			'2026-12-21 10:00:00'
		);

		self::assertSame( VerificationStateMachine::STATE_VERIFIED, $verified->state );
		self::assertTrue( $verified->is_fresh( $now_utc ) );
		self::assertFalse(
			$repo->has_inflight_attempt(
				VerificationOperation::SHAHKAR,
				$nc_hmac,
				'2026-11-21 09:55:00'
			)
		);

		// Mid-flight version supersede: if profile identity_version incremented from 1 -> 2 while Shahkar was in flight,
		// complete_shahkar_attempt transitions the row to EXPIRED (VERSION_SUPERSEDED) instead of VERIFIED!
		$corr_2  = AuditService::generate_correlation_id();
		$idem_2  = VerificationEvidenceRepository::build_idempotency_key(
			1,
			101,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			$nc_hmac,
			$corr_2
		);
		$pend_2  = $repo->create_pending_attempt(
			101,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'zohal',
			$idem_2,
			$nc_hmac
		);
		$res_2   = ShahkarMatchResult::matched( 'zohal', $corr_2, 200, 'provider_ref_102', 110 );
		$sup_rec = $repo->complete_shahkar_attempt(
			$pend_2->id,
			101,
			$res_2,
			'2026-12-21 10:00:00',
			2, // Live profile identity_version is now 2 (stale attempt captured version 1).
			1
		);

		self::assertSame( VerificationStateMachine::STATE_EXPIRED, $sup_rec->state );
		self::assertSame( VerificationFailureCategory::VERSION_SUPERSEDED, $sup_rec->safe_error_code );
		self::assertNull( $sup_rec->expires_at );

		// A terminal REJECTED or EXPIRED row in MariaDB cannot later transition to VERIFIED.
		try {
			$repo->transition_attempt_state(
				$sup_rec->id,
				101,
				VerificationOperation::SHAHKAR,
				VerificationStateMachine::STATE_VERIFIED
			);
			self::fail( 'Expected StorageException when attempting EXPIRED -> VERIFIED in MariaDB.' );
		} catch ( StorageException $e ) {
			self::assertSame( StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION, $e->get_safe_code() );
		}
	}

	/**
	 * 2. End-to-end P01-REV-001 enforcement in MariaDB:
	 *    ProfileAccessBoundary::bind_verified_identity_with_evidence() succeeds ONLY when a persisted,
	 *    fresh, version-matched, national_code_hmac-matched Shahkar VERIFIED row exists in wpig_verifications,
	 *    and rejects pending, rejected, expired, stale-version, or cross-user evidence.
	 */
	public function test_real_db_p01_rev_001_trusted_identity_binding_requires_persisted_shahkar_evidence(): void {
		$now_unix = 1795255200; // 2026-11-21 10:00:00 UTC.
		$now_utc  = gmdate( 'Y-m-d H:i:s', $now_unix );

		$kp            = self::make_key_provider();
		$crypto        = new SodiumCrypto( $kp );
		$fp            = new IdentityFingerprinter( $crypto );
		$audit_service = new AuditService( new AuditRepository( $this->wpdb, static fn(): string => $now_utc ) );
		$consent_repo  = new ConsentRepository(
			$this->wpdb,
			$audit_service,
			static fn(): string => $now_utc,
			static fn(): int => 1
		);
		$profile_repo  = new ProfileRepository(
			$this->wpdb,
			$crypto,
			$kp,
			$fp,
			static fn(): string => $now_utc,
			static fn(): int => 1
		);
		$evidence_repo = new VerificationEvidenceRepository(
			$this->wpdb,
			static fn(): string => $now_utc,
			static fn(): int => 1
		);

		$user_id   = 501;
		$other_uid = 502;
		$nc        = self::synthetic_national_code( 51 );
		$mob       = self::synthetic_mobile( 51 );
		$secret    = random_bytes( 32 );

		$active_actor = $user_id;
		$authorizer   = new AuthorizationService(
			static fn( int $id ): bool => in_array( $id, array( $user_id, $other_uid ), true ),
			static fn(): bool => false,
			static fn(): array => array( 'subscriber' ),
			static fn(): int => 1,
			static fn(): bool => false,
			static fn(): bool => true,
			static fn(): bool => false,
			AuthenticationContext::wordpress_request(
				static function () use ( &$active_actor ): int {
					return $active_actor;
				}
			),
			static fn( int $uid, int $bid, string $purp, string $now ) => $consent_repo->find_active_consent( $uid, $purp, $bid, $now )
		);

		$boundary = new ProfileAccessBoundary(
			$profile_repo,
			$authorizer,
			$secret,
			static fn(): int => 1,
			$audit_service,
			static fn(): int => $now_unix,
			$consent_repo,
			$evidence_repo
		);

		// 1. Create profile, record consent, and mark mobile OTP verified.
		$consent = $consent_repo->record_consent(
			$user_id,
			'1.0',
			ConsentRepository::hash_notice_text( 'Synthetic P02-A privacy notice' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
		);
		$boundary->create_own_profile( $user_id, $user_id, $nc, $mob, '1370/01/15' );
		$profile = $profile_repo->record_mobile_verified( $user_id, 1, $now_utc );
		self::assertNotNull( $profile->national_code_hmac );

		// 2. Attempting to bind with a legacy grant (without persisted Shahkar evidence in wpig_verifications) MUST fail closed!
		$unbacked_grant = VerificationAuthorityGrant::issue( $secret, 1, $user_id, 1, 1, null, 60, $now_unix );
		try {
			$boundary->bind_verified_identity( $user_id, $user_id, 1, 1, $unbacked_grant, $consent, 1 );
			self::fail( 'Expected AuthorizationException when no VERIFIED Shahkar row exists in wpig_verifications.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 3. Create a PENDING Shahkar attempt in wpig_verifications: still cannot issue grant or authorize binding.
		$corr_id = AuditService::generate_correlation_id();
		$idem    = VerificationEvidenceRepository::build_idempotency_key(
			1,
			$user_id,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			(string) $profile->national_code_hmac,
			$corr_id
		);
		$pending = $evidence_repo->create_pending_attempt(
			$user_id,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			$idem,
			$profile->national_code_hmac
		);

		try {
			VerificationAuthorityGrant::issue_from_verified_evidence(
				$secret,
				$pending,
				1,
				$user_id,
				1,
				1,
				(string) $profile->national_code_hmac,
				$now_utc,
				60,
				$now_unix
			);
			self::fail( 'Expected AuthorizationException when attempting to issue grant from PENDING evidence.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 4. Complete Shahkar attempt as VERIFIED in MariaDB, issue evidence-backed grant, and bind profile.
		$shahkar_res       = ShahkarMatchResult::matched( 'api_ir', $corr_id, 200, 'shahkar_ok_501', 150 );
		$verified_evidence = $evidence_repo->complete_shahkar_attempt(
			$pending->id,
			$user_id,
			$shahkar_res,
			'2026-12-21 10:00:00'
		);

		$backed_grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$secret,
			$verified_evidence,
			1,
			$user_id,
			1,
			1,
			(string) $profile->national_code_hmac,
			$now_utc,
			60,
			$now_unix
		);
		self::assertSame( $verified_evidence->id, $backed_grant->verification_evidence_id );

		$bound_profile = $boundary->bind_verified_identity_with_evidence(
			$user_id,
			$user_id,
			1,
			1,
			$backed_grant,
			$consent,
			1
		);

		self::assertSame( ProfileRecord::BINDING_BOUND, $bound_profile->binding_state );
		self::assertSame( ProfileRecord::STATE_VERIFIED, $bound_profile->identity_state );
		self::assertSame( $profile->national_code_hmac, $bound_profile->bound_national_code_hmac );

		// 5. D14 Cross-User Conflict: Even if User 502 obtains a persisted VERIFIED Shahkar evidence row for the same national code,
		// binding fails closed with CODE_IDENTITY_CONFLICT and logs identity.conflict_detected without exposing User 501.
		$active_actor  = $other_uid;
		$other_consent = $consent_repo->record_consent(
			$other_uid,
			'1.0',
			ConsentRepository::hash_notice_text( 'Synthetic P02-A privacy notice' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
		);
		$boundary->create_own_profile( $other_uid, $other_uid, $nc, self::synthetic_mobile( 52 ), '1372/05/10' );
		$other_profile = $profile_repo->record_mobile_verified( $other_uid, 1, $now_utc );

		$other_corr  = AuditService::generate_correlation_id();
		$other_idem  = VerificationEvidenceRepository::build_idempotency_key(
			1,
			$other_uid,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			(string) $other_profile->national_code_hmac,
			$other_corr
		);
		$other_pend  = $evidence_repo->create_pending_attempt(
			$other_uid,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			$other_idem,
			$other_profile->national_code_hmac
		);
		$other_ver   = $evidence_repo->complete_shahkar_attempt(
			$other_pend->id,
			$other_uid,
			ShahkarMatchResult::matched( 'api_ir', $other_corr, 200, 'shahkar_ok_502', 130 ),
			'2026-12-21 10:00:00'
		);
		$other_grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$secret,
			$other_ver,
			1,
			$other_uid,
			1,
			1,
			(string) $other_profile->national_code_hmac,
			$now_utc,
			60,
			$now_unix
		);

		try {
			$boundary->bind_verified_identity_with_evidence(
				$other_uid,
				$other_uid,
				1,
				1,
				$other_grant,
				$other_consent,
				1
			);
			self::fail( 'Expected StorageException::CODE_IDENTITY_CONFLICT on D14 duplicate national code.' );
		} catch ( StorageException $e ) {
			self::assertSame( StorageException::CODE_IDENTITY_CONFLICT, $e->get_safe_code() );
		}
	}
}
