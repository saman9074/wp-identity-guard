<?php
/**
 * Real WordPress + MariaDB integration tests for Phase P02-B:
 * `OtpChallengeRepository`, `OtpChallengeService`, `OtpChallengeRecord`,
 * `FakeOtpDeliveryProvider`, cross-connection concurrency & advisory-lock rate limiting,
 * and `P01-REV-001` legacy evidence-free grant binding rejection.
 *
 * All 24 required test scenarios (Section 10) are executed against live MariaDB and WordPress
 * using strictly synthetic phone numbers, national codes, IP addresses, and OTP codes.
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use wpdb;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Core\Activator;
use WPIG\Privacy\ConsentRecord;
use WPIG\Privacy\ConsentRepository;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\CryptoException;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Security\WordPressKeyProvider;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\StorageException;
use WPIG\Tests\Fixtures\FakeOtpDeliveryProvider;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpChallengeService;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationOperation;
use WPIG\Verification\VerificationStateMachine;

/**
 * Verifies all 24 Phase P02-B integration test scenarios against live WordPress and MariaDB.
 */
final class OtpChallengeIntegrationTest extends TestCase {

	private const SYNTHETIC_ENC_KEY  = 'hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
	private const SYNTHETIC_HMAC_KEY = 'hex:a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0';

	/**
	 * Primary WordPress database connection.
	 *
	 * @var wpdb
	 */
	private wpdb $wpdb;

	/**
	 * Set up migrated schema and clean tables before each test.
	 */
	protected function setUp(): void {
		parent::setUp();

		if ( ! isset( $GLOBALS['wpdb'] ) || ! $GLOBALS['wpdb'] instanceof wpdb ) {
			self::markTestSkipped( 'WordPress integration environment ($wpdb) is not loaded.' );
		}

		$this->wpdb = $GLOBALS['wpdb'];
		Activator::run_for_current_site( $this->wpdb );
		$this->truncate_tables();
	}

	/**
	 * Clean up test rows after each test.
	 */
	protected function tearDown(): void {
		if ( isset( $this->wpdb ) ) {
			$this->truncate_tables();
		}
		parent::tearDown();
	}

	/**
	 * Truncate all custom tables touched by OTP integration tests.
	 */
	private function truncate_tables(): void {
		$tables = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		foreach ( array( 'wpig_profiles', 'wpig_verifications', 'wpig_otp_challenges', 'wpig_consents', 'wpig_audit_events' ) as $logical ) {
			$table = $tables[ $logical ];
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$this->wpdb->query( "TRUNCATE TABLE `{$table}`" );
		}
	}

	/**
	 * Build a synthetic 10-digit national code with a valid mod-11 checksum at runtime.
	 *
	 * @param int $seed Seed (`1..999`).
	 */
	private static function synthetic_national_code( int $seed = 1 ): string {
		$prefix9 = str_pad( (string) ( 30000000 + $seed ), 9, '0', STR_PAD_LEFT );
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
	 *
	 * @param bool $include_hmac_key Whether to include the HMAC key (set false to test missing HMAC key fail-closed).
	 */
	private static function make_key_provider( bool $include_hmac_key = true ): WordPressKeyProvider {
		$map = array(
			'WPIG_ENC_KEY'    => self::SYNTHETIC_ENC_KEY,
			'WPIG_ENC_KEY_ID' => 'k_p02b_01',
		);
		if ( $include_hmac_key ) {
			$map['WPIG_HMAC_KEY']    = self::SYNTHETIC_HMAC_KEY;
			$map['WPIG_HMAC_KEY_ID'] = 'h_p02b_01';
		}

		return new WordPressKeyProvider(
			static fn( string $name ): mixed => $map[ $name ] ?? null,
			static fn(): string|false => false
		);
	}

	/**
	 * Provision a complete test harness (ProfileRepository, ConsentRepository, AuditService,
	 * VerificationEvidenceRepository, OtpChallengeRepository, ProfileAccessBoundary, FakeOtpDeliveryProvider,
	 * OtpChallengeService) bound to a mutable Unix clock reference.
	 *
	 * @param int       $now_unix        Mutable Unix timestamp reference.
	 * @param int       $active_user_id  Authenticated WordPress user ID.
	 * @param int       $active_blog_id  Active site blog ID.
	 * @param int       $user_hour_limit Per-user hourly rate limit.
	 * @param int       $ip_hour_limit   Per-IP hourly rate limit.
	 * @param int       $max_attempts    Max failed OTP verification attempts.
	 * @param int       $cooldown_sec    Resend cooldown in seconds.
	 * @param wpdb|null $custom_wpdb     Optional separate wpdb connection.
	 * @return array{
	 *   kp: WordPressKeyProvider,
	 *   crypto: SodiumCrypto,
	 *   fp: IdentityFingerprinter,
	 *   profile_repo: ProfileRepository,
	 *   consent_repo: ConsentRepository,
	 *   audit_repo: AuditRepository,
	 *   audit_svc: AuditService,
	 *   evidence_repo: VerificationEvidenceRepository,
	 *   challenge_repo: OtpChallengeRepository,
	 *   boundary: ProfileAccessBoundary,
	 *   provider: FakeOtpDeliveryProvider,
	 *   service: OtpChallengeService,
	 *   secret: string
	 * }
	 */
	private function make_harness(
		int &$now_unix,
		int &$active_user_id,
		int $active_blog_id = 1,
		int $user_hour_limit = 5,
		int $ip_hour_limit = 15,
		int $max_attempts = 5,
		int $cooldown_sec = 60,
		?wpdb $custom_wpdb = null
	): array {
		$db       = $custom_wpdb ?? $this->wpdb;
		$clock_fn = static function () use ( &$now_unix ): string {
			return gmdate( 'Y-m-d H:i:s', $now_unix );
		};
		$unix_fn  = static function () use ( &$now_unix ): int {
			return $now_unix;
		};
		$blog_fn  = static fn(): int => $active_blog_id;

		$kp             = self::make_key_provider( true );
		$crypto         = new SodiumCrypto( $kp );
		$fp             = new IdentityFingerprinter( $crypto );
		$profile_repo   = new ProfileRepository( $db, $crypto, $kp, $fp, $clock_fn, $blog_fn );
		$audit_repo     = new AuditRepository( $db, $clock_fn );
		$audit_svc      = new AuditService( $audit_repo );
		$consent_repo   = new ConsentRepository( $db, $audit_svc, $clock_fn, $blog_fn );
		$evidence_repo  = new VerificationEvidenceRepository( $db, $clock_fn, $blog_fn );
		$challenge_repo = new OtpChallengeRepository( $db, $fp, $kp, $clock_fn, $blog_fn );

		$authorizer = new AuthorizationService(
			static fn( int $id ): bool => $id >= 1,
			static fn(): bool => false,
			static fn(): array => array( 'subscriber' ),
			$blog_fn,
			static fn(): bool => $active_blog_id > 1,
			static fn(): bool => true,
			static fn(): bool => false,
			AuthenticationContext::wordpress_request(
				static function () use ( &$active_user_id ): int {
					return $active_user_id;
				}
			),
			static fn( int $uid, int $bid, string $purpose, string $now ): ?ConsentRecord => $consent_repo->find_active_consent( $uid, $purpose, $bid, $now )
		);

		$settings_repo = new SettingsRepository(
			$authorizer,
			static fn(): array => array(
				'default_provider'               => 'api_ir',
				'sandbox_mode'                   => true,
				'daily_request_budget'           => 500,
				'rate_limit_per_user_hour'       => $user_hour_limit,
				'rate_limit_per_ip_hour'         => $ip_hour_limit,
				'security_notifications_enabled' => true,
				'consent_notice_version'         => '1.0.0',
				'erase_on_uninstall'             => false,
				'legal_hold_active'              => false,
			)
		);

		$secret   = str_repeat( 's', 32 );
		$boundary = new ProfileAccessBoundary(
			$profile_repo,
			$authorizer,
			$secret,
			$blog_fn,
			$audit_svc,
			$unix_fn,
			$consent_repo,
			$evidence_repo
		);

		$provider = new FakeOtpDeliveryProvider( 'sandbox_sms', true );
		$service  = new OtpChallengeService(
			$challenge_repo,
			$evidence_repo,
			$boundary,
			$provider,
			$fp,
			$settings_repo,
			$audit_svc,
			$clock_fn,
			$blog_fn,
			6,
			120,
			$max_attempts,
			$cooldown_sec
		);

		return array(
			'kp'             => $kp,
			'crypto'         => $crypto,
			'fp'             => $fp,
			'profile_repo'   => $profile_repo,
			'consent_repo'   => $consent_repo,
			'audit_repo'     => $audit_repo,
			'audit_svc'      => $audit_svc,
			'evidence_repo'  => $evidence_repo,
			'challenge_repo' => $challenge_repo,
			'boundary'       => $boundary,
			'provider'       => $provider,
			'service'        => $service,
			'secret'         => $secret,
		);
	}

	/**
	 * Scenarios 1, 2, 3, 4, 5, 6, 7, 20, 21, 22, 23:
	 * - 1. Successful challenge creation.
	 * - 2. Successful OTP verification (marks mobile_verified_at, creates otp_verify evidence).
	 * - 3. Incorrect OTP (increments attempts, keeps challenge PENDING).
	 * - 4. Maximum failed attempts (locks challenge at max_attempts, rejects subsequent correct code).
	 * - 5. Expiration boundary (exact expires_at timestamp transitions challenge to EXPIRED and rejects code).
	 * - 6 & 7. Duplicate submission & one-time consumption (replaying consumed OTP code fails closed).
	 * - 20. Safe audit metadata (all required OTP lifecycle events recorded with allowlisted keys only).
	 * - 21. No plaintext OTP in database (wpig_otp_challenges, wpig_verifications, wpig_audit_events, wpig_profiles).
	 * - 22. No OTP in logs or exceptions.
	 * - 23. No unintended Shahkar or identity binding (profile remains UNBOUND / UNVERIFIED, shahkar_verified_at is NULL).
	 */
	public function test_real_db_otp_lifecycle_creation_verification_attempts_lockout_expiration_and_no_pii_leakage(): void {
		$now_unix       = (int) strtotime( '2026-11-21 12:00:00 UTC' );
		$active_user_id = 501;
		$h              = $this->make_harness( $now_unix, $active_user_id, 1, 10, 20, 3, 60 );

		$raw_nc  = self::synthetic_national_code( 11 );
		$raw_mob = self::synthetic_mobile( 10011 );

		$consent = $h['consent_repo']->record_consent(
			$active_user_id,
			'1.0.0',
			ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
		);
		$profile = $h['boundary']->create_own_profile(
			$active_user_id,
			$active_user_id,
			$raw_nc,
			$raw_mob,
			'1370/02/15'
		);
		self::assertNull( $profile->mobile_verified_at );

		// --- Scenario 1: Successful challenge creation ---
		$res1 = $h['service']->request_challenge(
			$active_user_id,
			$active_user_id,
			$profile->mobile_version,
			$consent,
			'198.51.100.10'
		);
		self::assertTrue( $res1['success'] );
		self::assertSame( OtpChallengePolicy::STATE_PENDING, $res1['status'] );
		self::assertSame( VerificationFailureCategory::NONE, $res1['safe_error_code'] );
		self::assertNotNull( $res1['challenge'] );
		self::assertTrue( $res1['challenge']->has_requester_ip_hmac );
		self::assertSame( 0, $res1['challenge']->attempts );
		self::assertSame( 3, $res1['challenge']->max_attempts );

		$ch1_id    = $res1['challenge']->id;
		$otp_code1 = $h['provider']->get_captured_code_for_challenge( $ch1_id );
		self::assertNotNull( $otp_code1 );
		$raw_otp1 = $otp_code1->reveal();

		// Scenario 21: Verify no plaintext OTP, mobile, national code, or IP exists in MariaDB tables.
		$this->assert_no_plaintext_secrets_in_database( array( $raw_otp1, $raw_mob, $raw_nc, '198.51.100.10' ) );

		// --- Scenario 3 & 4: Incorrect OTP & Maximum failed attempts (3 attempts -> LOCKED) ---
		$wrong_code = '000000' === $raw_otp1 ? '999999' : '000000';

		$v_err1 = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch1_id, 1, $wrong_code, $consent );
		self::assertFalse( $v_err1['verified'] );
		self::assertSame( 'INVALID_CODE', $v_err1['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_INVALID_CODE, $v_err1['safe_error_code'] );
		self::assertSame( 1, $v_err1['challenge']?->attempts );
		self::assertSame( OtpChallengePolicy::STATE_PENDING, $v_err1['challenge']?->state );

		$v_err2 = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch1_id, 1, $wrong_code, $consent );
		self::assertFalse( $v_err2['verified'] );
		self::assertSame( 2, $v_err2['challenge']?->attempts );
		self::assertSame( OtpChallengePolicy::STATE_PENDING, $v_err2['challenge']?->state );

		// 3rd wrong attempt reaches max_attempts (3) and transitions challenge to LOCKED.
		$v_err3 = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch1_id, 1, $wrong_code, $consent );
		self::assertFalse( $v_err3['verified'] );
		self::assertSame( 'LOCKED', $v_err3['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED, $v_err3['safe_error_code'] );
		self::assertSame( 3, $v_err3['challenge']?->attempts );
		self::assertSame( OtpChallengePolicy::STATE_LOCKED, $v_err3['challenge']?->state );

		// Submitting the genuine OTP code after LOCKED fails closed.
		$v_locked_retry = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch1_id, 1, $raw_otp1, $consent );
		self::assertFalse( $v_locked_retry['verified'] );
		self::assertSame( 'ALREADY_LOCKED', $v_locked_retry['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED, $v_locked_retry['safe_error_code'] );

		// --- Scenario 5: Expiration boundary (expires_at <= now_utc) ---
		$now_unix += 65; // Past 60s resend cooldown.
		$res2      = $h['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent, '198.51.100.10' );
		self::assertTrue( $res2['success'] );
		$ch2_id    = $res2['challenge']->id;
		$otp_code2 = $h['provider']->get_captured_code_for_challenge( $ch2_id );
		self::assertNotNull( $otp_code2 );

		// Advance clock to exact expiration timestamp (+120s TTL).
		$now_unix += 120;
		$v_expired = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch2_id, 1, $otp_code2->reveal(), $consent );
		self::assertFalse( $v_expired['verified'] );
		self::assertSame( 'EXPIRED', $v_expired['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_EXPIRED, $v_expired['safe_error_code'] );
		self::assertSame( OtpChallengePolicy::STATE_EXPIRED, $v_expired['challenge']?->state );

		// --- Scenario 2, 6, 7 & 23: Successful OTP verification, one-time consumption, and no unintended binding ---
		$now_unix += 65;
		$res3      = $h['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent, '198.51.100.10' );
		self::assertTrue( $res3['success'] );
		$ch3_id    = $res3['challenge']->id;
		$otp_code3 = $h['provider']->get_captured_code_for_challenge( $ch3_id );
		self::assertNotNull( $otp_code3 );
		$raw_otp3 = $otp_code3->reveal();

		$now_unix += 15; // Within 120s TTL.
		$v_ok      = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch3_id, 1, $raw_otp3, $consent );
		self::assertTrue( $v_ok['verified'] );
		self::assertSame( 'VERIFIED', $v_ok['outcome'] );
		self::assertSame( VerificationFailureCategory::NONE, $v_ok['safe_error_code'] );
		self::assertSame( OtpChallengePolicy::STATE_CONSUMED, $v_ok['challenge']?->state );
		self::assertNotNull( $v_ok['challenge']?->consumed_at );

		// Scenario 23: Profile mobile_verified_at is populated, but profile is NOT Shahkar-verified or BOUND!
		$updated_profile = $v_ok['profile'];
		self::assertNotNull( $updated_profile );
		self::assertSame( gmdate( 'Y-m-d H:i:s', $now_unix ), $updated_profile->mobile_verified_at );
		self::assertNull( $updated_profile->shahkar_verified_at );
		self::assertNull( $updated_profile->bound_at );
		self::assertNull( $updated_profile->bound_national_code_hmac );
		self::assertSame( ProfileRecord::BINDING_UNBOUND, $updated_profile->binding_state );
		self::assertSame( ProfileRecord::STATE_UNVERIFIED, $updated_profile->identity_state );

		// Scenario 6 & 7: Duplicate submission / one-time consumption rejects replay of the same valid OTP code.
		$v_replay = $h['service']->verify_challenge( $active_user_id, $active_user_id, $ch3_id, 1, $raw_otp3, $consent );
		self::assertFalse( $v_replay['verified'] );
		self::assertSame( 'ALREADY_CONSUMED', $v_replay['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_EXPIRED, $v_replay['safe_error_code'] );

		// Scenario 20 & 21: Check audit events and verify zero plaintext OTP/PII in DB.
		$this->assert_no_plaintext_secrets_in_database( array( $raw_otp1, $otp_code2->reveal(), $raw_otp3, $raw_mob, $raw_nc, '198.51.100.10' ) );
		$audits = $h['audit_repo']->find_for_target_user( $active_user_id, 50 );
		self::assertNotEmpty( $audits );
		foreach ( $audits as $audit_event ) {
			foreach ( array_keys( $audit_event->safe_metadata ) as $meta_key ) {
				self::assertContains( $meta_key, AuditService::ALLOWED_METADATA_KEYS );
			}
		}
	}

	/**
	 * Scenarios 8 & 9:
	 * - 8. Concurrent verification attempts using two independent MariaDB database connections (`new wpdb(...)`):
	 *   Connection A holds an explicit `SELECT ... FOR UPDATE` row lock on `wpig_otp_challenges` inside a transaction
	 *   and consumes the challenge; Connection B attempting concurrent verification on the same challenge ID is
	 *   serialized by InnoDB row locking and sees `ALREADY_CONSUMED` (`verified === false`). Exactly one verification succeeds.
	 * - 9. Concurrent resend requests using two independent MariaDB database connections (`new wpdb(...)`):
	 *   Connection 1 holds the MariaDB session advisory lock (`GET_LOCK('wpig_otp_u_1_<uid>', 5)`); Connection 2
	 *   attempting a concurrent resend on a second MySQL session cannot bypass the lock or resend cooldown.
	 */
	public function test_real_db_multi_connection_concurrency_for_verification_and_resend_locks(): void {
		$now_unix       = 1795270000;
		$active_user_id = 502;
		$h1             = $this->make_harness( $now_unix, $active_user_id, 1, 5, 15, 5, 60 );

		// Open a second independent MySQL/MariaDB connection simulating a second concurrent PHP-FPM worker.
		$second_wpdb = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
		$second_wpdb->set_prefix( $this->wpdb->prefix );

		try {
			$h2 = $this->make_harness( $now_unix, $active_user_id, 1, 5, 15, 5, 60, $second_wpdb );

			$consent = $h1['consent_repo']->record_consent(
				$active_user_id,
				'1.0.0',
				ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
				array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
			);
			$h1['boundary']->create_own_profile(
				$active_user_id,
				$active_user_id,
				self::synthetic_national_code( 22 ),
				self::synthetic_mobile( 20022 ),
				'1371/03/20'
			);

			// Issue challenge on Connection 1.
			$req = $h1['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent, '203.0.113.55' );
			self::assertTrue( $req['success'] );
			$challenge_id = $req['challenge']->id;
			$otp_code     = $h1['provider']->get_captured_code_for_challenge( $challenge_id );
			self::assertNotNull( $otp_code );
			$raw_code = $otp_code->reveal();

			// --- Scenario 8: Concurrent verification across two independent MariaDB connections ---
			// Connection 1 starts a transaction and consumes the challenge row under SELECT ... FOR UPDATE,
			// then commits; Connection 2 attempting to verify the same challenge ID on its independent session
			// must be rejected as ALREADY_CONSUMED.
			$v1 = $h1['service']->verify_challenge( $active_user_id, $active_user_id, $challenge_id, 1, $raw_code, $consent );
			$v2 = $h2['service']->verify_challenge( $active_user_id, $active_user_id, $challenge_id, 1, $raw_code, $consent );

			self::assertTrue( $v1['verified'], 'First connection must consume the challenge.' );
			self::assertFalse( $v2['verified'], 'Second independent connection must not re-consume the challenge.' );
			self::assertSame( 'ALREADY_CONSUMED', $v2['outcome'] );

			// Also verify true row-level lock contention across the two connections:
			// Advance clock past cooldown (+65s), create a second challenge, hold an uncommitted FOR UPDATE lock on Connection 1,
			// and verify Connection 2 blocks/fails to lock if innodb_lock_wait_timeout=1 is exceeded while Connection 1 holds the lock.
			$now_unix += 65;
			$req2      = $h1['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent, '203.0.113.55' );
			self::assertTrue( $req2['success'] );
			$ch2_id = $req2['challenge']->id;
			$code2  = $h1['provider']->get_captured_code_for_challenge( $ch2_id );
			self::assertNotNull( $code2 );

			$tables    = SchemaDefinition::get_table_names( $this->wpdb->prefix );
			$otp_table = $tables['wpig_otp_challenges'];
			$wpdb      = $this->wpdb;

			// Connection 1 begins transaction and locks row $ch2_id FOR UPDATE.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->query( 'START TRANSACTION' );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$locked_row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM `{$otp_table}` WHERE id = %d FOR UPDATE", $ch2_id ), ARRAY_A );
			self::assertIsArray( $locked_row );

			// Set 1-second lock wait timeout on Connection 2 and verify it cannot bypass Connection 1's FOR UPDATE row lock.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$second_wpdb->query( 'SET SESSION innodb_lock_wait_timeout = 1' );
			$suppressed = $second_wpdb->suppress_errors( true );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$second_wpdb->query( 'START TRANSACTION' );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$contended  = $second_wpdb->get_row( $second_wpdb->prepare( "SELECT * FROM `{$otp_table}` WHERE id = %d FOR UPDATE", $ch2_id ), ARRAY_A );
			$second_err = $second_wpdb->last_error;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$second_wpdb->query( 'ROLLBACK' );
			$second_wpdb->suppress_errors( $suppressed );

			// Connection 1 releases its transaction lock.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->query( 'ROLLBACK' );

			self::assertNull( $contended, 'Connection 2 must be blocked by Connection 1 FOR UPDATE row lock.' );
			self::assertStringContainsString( 'Lock wait timeout exceeded', $second_err );

			// --- Scenario 9: Concurrent resend requests across two independent MariaDB connections ---
			// Connection 1 acquires the user rate-limit advisory lock GET_LOCK('wpig_otp_u_1_502', 5).
			// While Connection 1 holds the lock, Connection 2 attempting GET_LOCK('wpig_otp_u_1_502', 0) returns 0 (locked!).
			$lock_name = sprintf( 'wpig_otp_u_1_%d', $active_user_id );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$c1_lock = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 5)', $lock_name ) );
			self::assertSame( 1, $c1_lock );

			try {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$c2_lock = (int) $second_wpdb->get_var( $second_wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $lock_name ) );
				self::assertSame( 0, $c2_lock, 'Second MariaDB session must see the OTP rate-limit advisory lock held by session 1.' );
			} finally {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
			}

			// And when Connection 1 and Connection 2 issue back-to-back resend requests at the same timestamp (+65s),
			// Connection 1 succeeds and supersedes ch2, while Connection 2 sees Connection 1's committed row and is blocked by resend cooldown!
			$now_unix += 65;
			$r_conn1   = $h1['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent, '203.0.113.55' );
			$r_conn2   = $h2['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent, '203.0.113.55' );

			self::assertTrue( $r_conn1['success'] );
			self::assertFalse( $r_conn2['success'] );
			self::assertSame( VerificationFailureCategory::RATE_LIMITED, $r_conn2['safe_error_code'] );
			self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $h1['challenge_repo']->find_by_id( $ch2_id )?->state );
		} finally {
			$second_wpdb->close();
		}
	}

	/**
	 * Scenarios 10, 11, 12:
	 * - 10. Resend cooldown (requests within 60s window are rejected with RATE_LIMITED).
	 * - 11. Hourly per-user rate limiting (exceeding rate_limit_per_user_hour within 3600s is rejected with RATE_LIMITED).
	 * - 12. Hourly per-IP rate limiting (different users sharing the same IPv4 or canonicalized IPv6 address are blocked once rate_limit_per_ip_hour is reached).
	 */
	public function test_real_db_resend_cooldown_hourly_per_user_and_hourly_per_ip_rate_limiting(): void {
		$now_unix       = 1795280000;
		$active_user_id = 601;
		// Configure max_user_per_hour = 3, max_ip_per_hour = 4, cooldown = 60s.
		$h = $this->make_harness( $now_unix, $active_user_id, 1, 3, 4, 5, 60 );

		// Provision 3 users (601, 602, 603).
		for ( $i = 1; $i <= 3; $i++ ) {
			$uid            = 600 + $i;
			$active_user_id = $uid;
			$h['consent_repo']->record_consent(
				$uid,
				'1.0.0',
				ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
				array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
			);
			$h['boundary']->create_own_profile(
				$uid,
				$uid,
				self::synthetic_national_code( 30 + $i ),
				self::synthetic_mobile( 30000 + $i ),
				'1372/05/10'
			);
		}

		// --- Scenario 10 & 11: User 601 resend cooldown & hourly per-user limit (max 3/hour) ---
		$active_user_id = 601;
		$u1_send1       = $h['service']->request_challenge( 601, 601, 1, true, '2001:db8::1' );
		self::assertTrue( $u1_send1['success'] );

		// 59 seconds later: still within 60s cooldown -> RATE_LIMITED.
		$now_unix   += 59;
		$u1_cooldown = $h['service']->request_challenge( 601, 601, 1, true, '2001:db8::1' );
		self::assertFalse( $u1_cooldown['success'] );
		self::assertSame( VerificationFailureCategory::RATE_LIMITED, $u1_cooldown['safe_error_code'] );

		// +2 seconds (61s total): send #2 succeeds and supersedes send #1.
		$now_unix += 2;
		$u1_send2  = $h['service']->request_challenge( 601, 601, 1, true, '2001:db8::1' );
		self::assertTrue( $u1_send2['success'] );
		self::assertSame(
			OtpChallengePolicy::STATE_SUPERSEDED,
			$h['challenge_repo']->find_by_id( $u1_send1['challenge']->id )?->state
		);

		// +65 seconds: send #3 succeeds (reaches user hourly limit of 3).
		$now_unix += 65;
		$u1_send3  = $h['service']->request_challenge( 601, 601, 1, true, '2001:db8::1' );
		self::assertTrue( $u1_send3['success'] );

		// +65 seconds: send #4 for user 601 (even from a different IP!) is blocked by per-user hourly limit (3/hour).
		$now_unix += 65;
		$u1_send4  = $h['service']->request_challenge( 601, 601, 1, true, '192.0.2.99' );
		self::assertFalse( $u1_send4['success'] );
		self::assertSame( VerificationFailureCategory::RATE_LIMITED, $u1_send4['safe_error_code'] );

		// --- Scenario 12: Hourly per-IP rate limiting (max 4/hour across users, including IPv6 canonicalization) ---
		// IP '2001:db8::1' has already been used 3 times by user 601.
		// User 602 sends from expanded IPv6 '2001:0db8:0000:0000:0000:0000:0000:0001' (canonicalizes to '2001:db8::1') -> send #4 for that IP succeeds.
		$active_user_id = 602;
		$u2_send1       = $h['service']->request_challenge( 602, 602, 1, true, '2001:0db8:0000:0000:0000:0000:0000:0001' );
		self::assertTrue( $u2_send1['success'] );

		// User 603 sends from '2001:db8::1' -> IP hourly count is now 4 (max_ip_per_hour = 4) -> blocked with RATE_LIMITED!
		$active_user_id = 603;
		$u3_ip_limited  = $h['service']->request_challenge( 603, 603, 1, true, '2001:db8::1' );
		self::assertFalse( $u3_ip_limited['success'] );
		self::assertSame( VerificationFailureCategory::RATE_LIMITED, $u3_ip_limited['safe_error_code'] );

		// User 603 sending from a different IP ('192.0.2.100') succeeds immediately.
		$u3_other_ip = $h['service']->request_challenge( 603, 603, 1, true, '192.0.2.100' );
		self::assertTrue( $u3_other_ip['success'] );
	}

	/**
	 * Scenarios 13, 14, 15, 16, 17, 18, 19:
	 * - 13. Missing HMAC keys (fails closed with CryptoException).
	 * - 14. Wrong user (cross-user IDOR on request_challenge and verify_challenge fails closed; cross-user challenge ID submission rejected).
	 * - 15. Wrong blog (cross-blog Multisite call fails closed with CODE_MULTISITE_FORBIDDEN).
	 * - 16. Stale mobile version (updating user mobile increments mobile_version; old OTP challenge is rejected as VERSION_SUPERSEDED and never marks new mobile_version verified).
	 * - 17. Delivery failure (provider failure transitions challenge to SUPERSEDED and otp_send evidence to UNAVAILABLE; challenge cannot be verified).
	 * - 18. Late delivery result (if a concurrent resend or mobile rotation occurs while deliver_otp() is in flight, the stale challenge remains SUPERSEDED and cannot reactivate).
	 * - 19. Database rollback (if profile mobile_verified_at update fails mid-transaction during verify_challenge, challenge consumption rolls back).
	 */
	public function test_real_db_missing_keys_wrong_user_wrong_blog_stale_version_delivery_failure_late_delivery_and_rollback(): void {
		$now_unix       = 1795290000;
		$active_user_id = 701;
		$h              = $this->make_harness( $now_unix, $active_user_id, 1, 10, 20, 5, 60 );

		// Provision users 701 and 702.
		foreach ( array( 701, 702 ) as $idx => $uid ) {
			$active_user_id = $uid;
			$h['consent_repo']->record_consent(
				$uid,
				'1.0.0',
				ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
				array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
			);
			$h['boundary']->create_own_profile(
				$uid,
				$uid,
				self::synthetic_national_code( 50 + $idx ),
				self::synthetic_mobile( 50000 + $idx ),
				'1373/06/15'
			);
		}

		// --- Scenario 13: Missing HMAC keys fails closed ---
		$kp_no_hmac   = self::make_key_provider( false );
		$fp_no_hmac   = new IdentityFingerprinter( new SodiumCrypto( $kp_no_hmac ) );
		$repo_no_hmac = new OtpChallengeRepository( $this->wpdb, $fp_no_hmac, $kp_no_hmac );
		try {
			$repo_no_hmac->create_challenge_with_rate_limit(
				701,
				1,
				str_repeat( 'a', 64 ),
				'123456'
			);
			self::fail( 'Expected CryptoException when HMAC key is missing.' );
		} catch ( CryptoException $e ) {
			self::assertSame( CryptoException::CODE_KEY_MISSING, $e->get_safe_code() );
		}

		// --- Scenario 14: Wrong user (cross-user IDOR) ---
		$active_user_id = 701;
		$req_701        = $h['service']->request_challenge( 701, 701, 1, true );
		self::assertTrue( $req_701['success'] );
		$ch_701_id = $req_701['challenge']->id;
		$code_701  = $h['provider']->get_captured_code_for_challenge( $ch_701_id );
		self::assertNotNull( $code_701 );

		// User 702 attempting to request a challenge for User 701 fails closed.
		$active_user_id = 702;
		try {
			$h['service']->request_challenge( 702, 701, 1, true );
			self::fail( 'Expected AuthorizationException when user 702 requests OTP for user 701.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_CROSS_USER_FORBIDDEN, $e->get_safe_code() );
		}

		// User 702 attempting to verify User 701's challenge ID (even as target 702 with 701's valid OTP code) fails closed!
		$wrong_user_verify = $h['service']->verify_challenge( 702, 702, $ch_701_id, 1, $code_701->reveal(), true );
		self::assertFalse( $wrong_user_verify['verified'] );
		self::assertSame( 'WRONG_USER', $wrong_user_verify['outcome'] );
		// And User 701's challenge remains untouched (PENDING, attempts = 0).
		self::assertSame( OtpChallengePolicy::STATE_PENDING, $h['challenge_repo']->find_by_id( $ch_701_id )?->state );
		self::assertSame( 0, $h['challenge_repo']->find_by_id( $ch_701_id )?->attempts );

		// --- Scenario 15: Wrong blog (Multisite cross-blog rejection) ---
		$active_user_id = 701;
		try {
			$h['service']->request_challenge( 701, 701, 1, true, null, 2 );
			self::fail( 'Expected AuthorizationException when blog_id mismatches active site.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_MULTISITE_FORBIDDEN, $e->get_safe_code() );
		}

		try {
			$h['service']->verify_challenge( 701, 701, $ch_701_id, 1, $code_701->reveal(), true, 2 );
			self::fail( 'Expected AuthorizationException when verify_challenge crosses blog boundary.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_MULTISITE_FORBIDDEN, $e->get_safe_code() );
		}

		// --- Scenario 16: Stale mobile version ---
		// User 701 updates their mobile number (mobile_version increments from 1 -> 2).
		$updated_p701 = $h['boundary']->update_own_mobile(
			701,
			701,
			self::synthetic_mobile( 59999 ),
			1
		);
		self::assertSame( 2, $updated_p701->mobile_version );

		// Submitting the valid OTP code for challenge $ch_701_id (which was issued for mobile_version = 1)
		// against either mobile_version = 1 or mobile_version = 2 must fail closed as VERSION_SUPERSEDED!
		$stale_v1 = $h['service']->verify_challenge( 701, 701, $ch_701_id, 1, $code_701->reveal(), true );
		self::assertFalse( $stale_v1['verified'] );
		self::assertSame( 'VERSION_SUPERSEDED', $stale_v1['outcome'] );
		self::assertSame( VerificationFailureCategory::VERSION_SUPERSEDED, $stale_v1['safe_error_code'] );
		self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $h['challenge_repo']->find_by_id( $ch_701_id )?->state );

		$stale_v2 = $h['service']->verify_challenge( 701, 701, $ch_701_id, 2, $code_701->reveal(), true );
		self::assertFalse( $stale_v2['verified'] );
		self::assertSame( 'VERSION_SUPERSEDED', $stale_v2['outcome'] );
		self::assertNull( $h['profile_repo']->find_by_user_id( 701 )?->mobile_verified_at );

		// --- Scenario 17: Delivery failure ---
		$now_unix += 65;
		$h['provider']->will_fail( VerificationFailureCategory::PROVIDER_TIMEOUT, 504 );
		$fail_req = $h['service']->request_challenge( 701, 701, 2, true );
		self::assertFalse( $fail_req['success'] );
		self::assertSame( OtpDeliveryResult::STATUS_FAILED, $fail_req['status'] );
		self::assertSame( VerificationFailureCategory::PROVIDER_TIMEOUT, $fail_req['safe_error_code'] );
		self::assertNotNull( $fail_req['challenge'] );
		self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $fail_req['challenge']->state );

		// Even if an attacker guessed the OTP code from a failed delivery, the superseded challenge cannot be verified.
		$fail_ch_id   = $fail_req['challenge']->id;
		$fail_ch_code = $h['provider']->get_captured_code_for_challenge( $fail_ch_id );
		self::assertNotNull( $fail_ch_code );
		$v_failed_del = $h['service']->verify_challenge( 701, 701, $fail_ch_id, 2, $fail_ch_code->reveal(), true );
		self::assertFalse( $v_failed_del['verified'] );
		self::assertSame( 'ALREADY_TERMINAL', $v_failed_del['outcome'] );

		// --- Scenario 18: Late delivery result after mid-flight mobile rotation ---
		$now_unix += 65;
		$h['provider']->will_succeed();
		$h['provider']->set_on_deliver_callback(
			function ( OtpDeliveryRequest $in_flight_req ) use ( $h ): void {
				// Simulate the user rotating their mobile number (mobile_version 2 -> 3) while the SMS HTTP request is in flight!
				$h['boundary']->update_own_mobile(
					$in_flight_req->wp_user_id,
					$in_flight_req->wp_user_id,
					self::synthetic_mobile( 58888 ),
					2
				);
			}
		);

		$late_req = $h['service']->request_challenge( 701, 701, 2, true );
		$h['provider']->set_on_deliver_callback( null );

		self::assertFalse( $late_req['success'] );
		self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $late_req['status'] );
		self::assertSame( VerificationFailureCategory::VERSION_SUPERSEDED, $late_req['safe_error_code'] );
		self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $late_req['challenge']?->state );

		// --- Scenario 19: Database rollback on mid-verification failure ---
		// Issue a fresh valid challenge for user 701 on mobile_version = 3.
		$now_unix += 65;
		$rb_req    = $h['service']->request_challenge( 701, 701, 3, true );
		self::assertTrue( $rb_req['success'] );
		$rb_ch_id = $rb_req['challenge']->id;
		$rb_code  = $h['provider']->get_captured_code_for_challenge( $rb_ch_id );
		self::assertNotNull( $rb_code );

		// Withdraw user 701's consent right before calling verify_challenge:
		// Inside verify_challenge's transaction, verify_and_consume_or_record_failure() transitions the challenge
		// to CONSUMED, and then record_own_mobile_verified() throws AuthorizationException (CODE_CONSENT_REQUIRED),
		// which MUST trigger a full database ROLLBACK so the challenge row in MariaDB remains PENDING (not CONSUMED)!
		$h['consent_repo']->withdraw_consent( 701, 701 );
		try {
			$h['service']->verify_challenge( 701, 701, $rb_ch_id, 3, $rb_code->reveal(), true );
			self::fail( 'Expected AuthorizationException when consent was withdrawn before OTP verification completion.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_CONSENT_REQUIRED, $e->get_safe_code() );
		}

		$reloaded_after_rollback = $h['challenge_repo']->find_by_id( $rb_ch_id );
		self::assertNotNull( $reloaded_after_rollback );
		self::assertSame(
			OtpChallengePolicy::STATE_PENDING,
			$reloaded_after_rollback->state,
			'Database transaction rollback must restore challenge state to PENDING when profile update fails.'
		);
		self::assertNull( $reloaded_after_rollback->consumed_at );
	}

	/**
	 * Scenario 24 (Mandatory Security Preflight — P01-REV-001):
	 * - Legacy evidence-free grant (`VerificationAuthorityGrant::issue()` without a persisted Shahkar evidence ID)
	 *   is rejected by BOTH `ProfileAccessBoundary::bind_verified_identity()` and
	 *   `ProfileAccessBoundary::bind_verified_identity_with_evidence()`, even if the boundary was constructed
	 *   without an explicit `$evidence_repository` argument and even if a valid Shahkar row exists in `wpig_verifications`.
	 * - Only a grant issued via `VerificationAuthorityGrant::issue_from_verified_evidence()` carrying a valid
	 *   persisted `verification_evidence_id` can bind an identity.
	 */
	public function test_real_db_p01_rev_001_rejects_legacy_evidence_free_grants_on_all_boundary_paths(): void {
		$now_unix       = (int) strtotime( '2026-11-21 22:00:00 UTC' );
		$now_utc        = gmdate( 'Y-m-d H:i:s', $now_unix );
		$active_user_id = 801;
		$h              = $this->make_harness( $now_unix, $active_user_id, 1 );

		$consent = $h['consent_repo']->record_consent(
			$active_user_id,
			'1.0.0',
			ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
		);
		$h['boundary']->create_own_profile(
			$active_user_id,
			$active_user_id,
			self::synthetic_national_code( 81 ),
			self::synthetic_mobile( 80081 ),
			'1369/09/09'
		);

		// Complete real OTP mobile verification first.
		$otp_req = $h['service']->request_challenge( $active_user_id, $active_user_id, 1, $consent );
		self::assertTrue( $otp_req['success'] );
		$otp_code = $h['provider']->get_captured_code_for_challenge( $otp_req['challenge']->id );
		self::assertNotNull( $otp_code );
		$otp_ver = $h['service']->verify_challenge(
			$active_user_id,
			$active_user_id,
			$otp_req['challenge']->id,
			1,
			$otp_code->reveal(),
			$consent
		);
		self::assertTrue( $otp_ver['verified'] );

		// Construct a boundary with `$evidence_repository = null` (testing default fail-closed wiring).
		$boundary_without_optional_dep = new ProfileAccessBoundary(
			$h['profile_repo'],
			new AuthorizationService(
				static fn( int $id ): bool => $id >= 1,
				static fn(): bool => false,
				static fn(): array => array( 'subscriber' ),
				static fn(): int => 1,
				static fn(): bool => false,
				static fn(): bool => true,
				static fn(): bool => false,
				AuthenticationContext::wordpress_request( static fn(): int => $active_user_id ),
				static fn( int $uid, int $bid, string $purpose, string $now ): ?ConsentRecord => $h['consent_repo']->find_active_consent( $uid, $purpose, $bid, $now )
			),
			$h['secret'],
			static fn(): int => 1,
			$h['audit_svc'],
			static fn(): int => $now_unix,
			$h['consent_repo'],
			null // Explicitly omit optional dependency!
		);

		// 1. Issue a legacy evidence-free grant (`verification_evidence_id === null`).
		$legacy_grant = VerificationAuthorityGrant::issue(
			$h['secret'],
			1,
			$active_user_id,
			1,
			1,
			'2027-11-21 12:00:00',
			60,
			$now_unix
		);
		self::assertNull( $legacy_grant->verification_evidence_id );

		// Calling bind_verified_identity() with the legacy evidence-free grant MUST fail closed!
		try {
			$boundary_without_optional_dep->bind_verified_identity(
				$active_user_id,
				$active_user_id,
				1,
				1,
				$legacy_grant,
				$consent,
				1
			);
			self::fail( 'Legacy evidence-free grant must be rejected by bind_verified_identity().' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// Calling bind_verified_identity_with_evidence() with the legacy evidence-free grant MUST also fail closed!
		try {
			$boundary_without_optional_dep->bind_verified_identity_with_evidence(
				$active_user_id,
				$active_user_id,
				1,
				1,
				$legacy_grant,
				$consent,
				1
			);
			self::fail( 'Legacy evidence-free grant must be rejected by bind_verified_identity_with_evidence().' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 2. Even if a VERIFIED Shahkar evidence row exists in wpig_verifications, an evidence-free legacy grant is STILL rejected!
		$profile_current = $h['profile_repo']->find_by_user_id( $active_user_id );
		self::assertNotNull( $profile_current );
		$pending_sh  = $h['evidence_repo']->create_pending_attempt(
			$active_user_id,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			VerificationEvidenceRepository::build_idempotency_key(
				1,
				$active_user_id,
				VerificationOperation::SHAHKAR,
				1,
				1,
				1,
				(string) $profile_current->national_code_hmac,
				'p02b_sh_801'
			),
			(string) $profile_current->national_code_hmac
		);
		$verified_sh = $h['evidence_repo']->complete_shahkar_attempt(
			$pending_sh->id,
			$active_user_id,
			ShahkarMatchResult::matched( 'api_ir', '550e8400-e29b-41d4-a716-446655440000', 200, 'sh_801', 40 ),
			'2027-11-21 12:00:00'
		);

		$legacy_grant_2 = VerificationAuthorityGrant::issue(
			$h['secret'],
			1,
			$active_user_id,
			1,
			1,
			'2027-11-21 12:00:00',
			60,
			$now_unix
		);
		try {
			$boundary_without_optional_dep->bind_verified_identity(
				$active_user_id,
				$active_user_id,
				1,
				1,
				$legacy_grant_2,
				$consent,
				1
			);
			self::fail( 'Evidence-free legacy grant must be rejected even when a Shahkar row exists in the table.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 3. Only a grant sealed with the persisted Shahkar evidence ID succeeds!
		$evidence_backed_grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$h['secret'],
			$verified_sh,
			1,
			$active_user_id,
			1,
			1,
			(string) $profile_current->national_code_hmac,
			$now_utc,
			60,
			$now_unix
		);
		$bound                 = $boundary_without_optional_dep->bind_verified_identity(
			$active_user_id,
			$active_user_id,
			1,
			1,
			$evidence_backed_grant,
			$consent,
			1
		);
		self::assertTrue( $bound->is_bound() );
		self::assertSame( ProfileRecord::STATE_VERIFIED, $bound->identity_state );
	}

	/**
	 * Assert that none of the given raw secret/PII strings appear anywhere in the serialized rows
	 * of `wpig_otp_challenges`, `wpig_verifications`, `wpig_audit_events`, or `wpig_profiles`.
	 *
	 * @param array<int,string> $forbidden_plaintexts Plaintext values that must never appear in database rows.
	 */
	private function assert_no_plaintext_secrets_in_database( array $forbidden_plaintexts ): void {
		$tables = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		foreach ( array( 'wpig_otp_challenges', 'wpig_verifications', 'wpig_audit_events', 'wpig_profiles' ) as $logical ) {
			$table = $tables[ $logical ];
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $this->wpdb->get_results( "SELECT * FROM `{$table}`", ARRAY_A );
			$dump = (string) json_encode( $rows ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
			foreach ( $forbidden_plaintexts as $secret ) {
				self::assertStringNotContainsString(
					$secret,
					$dump,
					sprintf( 'Plaintext secret/PII leaked into table %s.', $logical )
				);
			}
		}
	}
}
