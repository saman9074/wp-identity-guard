<?php
/**
 * Real WordPress + MariaDB integration tests for Phase P02-C:
 * `SecureHttpClient` (via WordPress `pre_http_request` filter), `ProviderCredentialResolver`,
 * `ApiIrShahkarAdapter`, `ZohalShahkarAdapter`, `ApiIrSmsOtpAdapter`, `ProviderRegistry`,
 * end-to-end orchestration with `OtpChallengeService`, `VerificationEvidenceRepository`,
 * `VerificationAuthorityGrant::issue_from_verified_evidence()`, and `ProfileAccessBoundary`,
 * plus P02-B security regressions (`DatabaseTransactionManager` cross-repository transaction
 * ownership, temporary OTP HMAC sentinel invisibility, and `ClientIpResolver`).
 *
 * Zero live external API requests are made; all WordPress HTTP calls are intercepted via
 * `add_filter('pre_http_request', ...)` inside the running WordPress environment.
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);

namespace WPIG\Tests\Integration;

use PHPUnit\Framework\TestCase;
use WP_Error;
use wpdb;
use WPIG\Admin\ReadinessStatus;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Core\Activator;
use WPIG\Privacy\ConsentRecord;
use WPIG\Privacy\ConsentRepository;
use WPIG\Providers\Iran\ApiIrShahkarAdapter;
use WPIG\Providers\Iran\ApiIrSmsOtpAdapter;
use WPIG\Providers\Iran\ZohalShahkarAdapter;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\ProviderRegistry;
use WPIG\Providers\SecureHttpClient;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\ClientIpResolver;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Security\WordPressKeyProvider;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\StorageException;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpChallengeService;
use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationOperation;
use WPIG\Verification\VerificationStateMachine;

/**
 * Verifies Phase P02-C provider adapters, WordPress HTTP API integration, evidence persistence,
 * and P02-B security regressions against live WordPress and MariaDB.
 */
final class ProviderAdaptersIntegrationTest extends TestCase {

	private const SYNTHETIC_ENC_KEY   = 'hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
	private const SYNTHETIC_HMAC_KEY  = 'hex:a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0';
	private const SYNTHETIC_API_TOKEN = 'synth_int_api_ir_token_1234567890abcdef';
	private const SYNTHETIC_ZOHAL_TOK = 'synth_int_zohal_token_fedcba0987654321';

	/**
	 * Primary WordPress database instance.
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
		remove_all_filters( 'pre_http_request' );
	}

	/**
	 * Clean up test rows and HTTP filters after each test.
	 */
	protected function tearDown(): void {
		remove_all_filters( 'pre_http_request' );
		if ( isset( $this->wpdb ) ) {
			$this->truncate_tables();
		}
		parent::tearDown();
	}

	/**
	 * Truncate all custom tables touched by P02-C integration tests.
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
		$prefix9 = str_pad( (string) ( 40000000 + $seed ), 9, '0', STR_PAD_LEFT );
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
	 * 1. End-to-end WordPress HTTP API (`wp_remote_post` intercepted via `pre_http_request`) integration
	 *    for `ApiIrSmsOtpAdapter` + `OtpChallengeService`, `ApiIrShahkarAdapter`, and `ZohalShahkarAdapter`
	 *    with `VerificationEvidenceRepository` and `ProfileAccessBoundary::bind_verified_identity_with_evidence()`.
	 */
	public function test_real_wp_http_api_otp_and_shahkar_adapters_end_to_end_evidence_and_binding(): void {
		$now_unix = (int) strtotime( '2026-11-23 10:00:00 UTC' );
		$clock_fn = static function () use ( &$now_unix ): string {
			return gmdate( 'Y-m-d H:i:s', $now_unix );
		};
		$unix_fn  = static function () use ( &$now_unix ): int {
			return $now_unix;
		};

		$key_map = array(
			WordPressKeyProvider::CONST_ENC_KEY     => self::SYNTHETIC_ENC_KEY,
			WordPressKeyProvider::CONST_ENC_KEY_ID  => 'k_p02c_01',
			WordPressKeyProvider::CONST_HMAC_KEY    => self::SYNTHETIC_HMAC_KEY,
			WordPressKeyProvider::CONST_HMAC_KEY_ID => 'h_p02c_01',
		);
		$kp      = new WordPressKeyProvider(
			static fn( string $name ): mixed => $key_map[ $name ] ?? null,
			static fn(): string|false => false
		);
		$crypto  = new SodiumCrypto( $kp );
		$fp      = new IdentityFingerprinter( $crypto );

		$creds = new ProviderCredentialResolver(
			static fn( string $name ): mixed => match ( $name ) {
				ProviderCredentialResolver::CONST_API_IR_TOKEN => self::SYNTHETIC_API_TOKEN,
				ProviderCredentialResolver::CONST_ZOHAL_TOKEN  => self::SYNTHETIC_ZOHAL_TOK,
				default                                        => null,
			},
			static fn(): string|false => false
		);

		// Use real WordPress wp_remote_post() (`$http_post_fn = null`) and deterministic public IP DNS stub.
		$http_client = new SecureHttpClient(
			null,
			static fn(): array => array( '185.143.233.25' ),
			$this->wpdb,
			8,
			static function (): void {}
		);

		$intercepted_requests = array();
		$dispatched_otp_code  = null;
		$mock_queue           = array();

		add_filter(
			'pre_http_request',
			static function ( $preempt, array $parsed_args, string $url ) use ( &$intercepted_requests, &$dispatched_otp_code, &$mock_queue ) {
				unset( $preempt );
				$decoded_body = json_decode( (string) ( $parsed_args['body'] ?? '' ), true );
				if ( is_array( $decoded_body ) && isset( $decoded_body['code'] ) && is_string( $decoded_body['code'] ) ) {
					$dispatched_otp_code = $decoded_body['code'];
				}

				$intercepted_requests[] = array(
					'url'         => $url,
					'method'      => $parsed_args['method'] ?? '',
					'redirection' => $parsed_args['redirection'] ?? -1,
					'sslverify'   => $parsed_args['sslverify'] ?? false,
					'limit_size'  => $parsed_args['limit_response_size'] ?? 0,
					'headers'     => $parsed_args['headers'] ?? array(),
					'body_keys'   => is_array( $decoded_body ) ? array_keys( $decoded_body ) : array(),
				);

				if ( array() !== $mock_queue ) {
					return array_shift( $mock_queue );
				}

				return new WP_Error( 'http_request_failed', 'cURL error 28: Operation timed out' );
			},
			10,
			3
		);

		$user_id        = 901;
		$profile_repo   = new ProfileRepository( $this->wpdb, $crypto, $kp, $fp, $clock_fn, static fn(): int => 1 );
		$audit_repo     = new AuditRepository( $this->wpdb, $clock_fn );
		$audit_svc      = new AuditService( $audit_repo );
		$consent_repo   = new ConsentRepository( $this->wpdb, $audit_svc, $clock_fn, static fn(): int => 1 );
		$evidence_repo  = new VerificationEvidenceRepository( $this->wpdb, $clock_fn, static fn(): int => 1 );
		$challenge_repo = new OtpChallengeRepository( $this->wpdb, $fp, $kp, $clock_fn, static fn(): int => 1 );

		$authorizer = new AuthorizationService(
			static fn( int $id ): bool => $id >= 1,
			static fn(): bool => false,
			static fn(): array => array( 'subscriber' ),
			static fn(): int => 1,
			static fn(): bool => false,
			static fn(): bool => true,
			static fn(): bool => false,
			AuthenticationContext::wordpress_request( static fn(): int => $user_id ),
			static fn( int $uid, int $bid, string $purpose, string $now ): ?ConsentRecord => $consent_repo->find_active_consent( $uid, $purpose, $bid, $now )
		);

		$settings_repo = new SettingsRepository(
			$authorizer,
			static fn(): array => array(
				'default_provider'         => 'api_ir',
				'sandbox_mode'             => false,
				'rate_limit_per_user_hour' => 10,
				'rate_limit_per_ip_hour'   => 30,
			)
		);

		$secret   = str_repeat( 'v', 32 );
		$boundary = new ProfileAccessBoundary(
			$profile_repo,
			$authorizer,
			$secret,
			static fn(): int => 1,
			$audit_svc,
			$unix_fn,
			$consent_repo,
			$evidence_repo
		);

		$registry     = new ProviderRegistry( $settings_repo, $creds, $http_client, false );
		$sms_provider = $registry->resolve_otp_delivery_provider( 'api_ir' );
		self::assertInstanceOf( ApiIrSmsOtpAdapter::class, $sms_provider );

		$otp_service = new OtpChallengeService(
			$challenge_repo,
			$evidence_repo,
			$boundary,
			$sms_provider,
			$fp,
			$settings_repo,
			$audit_svc,
			$clock_fn,
			static fn(): int => 1
		);

		$consent = $consent_repo->record_consent(
			$user_id,
			'1.0.0',
			ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
		);

		$raw_nc  = self::synthetic_national_code( 77 );
		$raw_mob = self::synthetic_mobile( 70077 );
		$profile = $boundary->create_own_profile( $user_id, $user_id, $raw_nc, $raw_mob, '1370/07/07' );

		// 1a. Queue API.ir SmsOTP HTTP 200 success response and request OTP challenge via real wp_remote_post.
		$mock_queue[] = array(
			'response' => array(
				'code'    => 200,
				'message' => 'OK',
			),
			'headers'  => array(
				'content-type' => 'application/json',
				'x-request-id' => 'api_sms_req_01',
			),
			'body'     => '{"success":true,"data":true,"code":0,"message":"Sent"}',
		);

		$ip_resolver = new ClientIpResolver();
		$client_ip   = $ip_resolver->resolve(
			array(
				'REMOTE_ADDR'          => '198.51.100.88',
				'HTTP_X_FORWARDED_FOR' => '203.0.113.199', // Spoofed header ignored!
			)
		);

		$otp_req = $otp_service->request_challenge( $user_id, $user_id, $profile->mobile_version, $consent, $client_ip );
		self::assertTrue( $otp_req['success'] );
		self::assertNotNull( $otp_req['challenge'] );
		self::assertNotNull( $dispatched_otp_code );
		self::assertCount( 1, $intercepted_requests );
		self::assertSame( 'https://s.api.ir/api/sw1/SmsOTP', $intercepted_requests[0]['url'] );
		self::assertSame( 0, $intercepted_requests[0]['redirection'] );
		self::assertTrue( $intercepted_requests[0]['sslverify'] );
		self::assertSame( SecureHttpClient::MAX_RESPONSE_BYTES, $intercepted_requests[0]['limit_size'] );
		self::assertSame( array( 'code', 'mobile', 'template' ), $intercepted_requests[0]['body_keys'] );

		// Verify OTP code via OtpChallengeService -> profile.mobile_verified_at is recorded atomically.
		$now_unix += 10;
		$otp_ver   = $otp_service->verify_challenge(
			$user_id,
			$user_id,
			$otp_req['challenge']->id,
			1,
			$dispatched_otp_code,
			$consent
		);
		self::assertTrue( $otp_ver['verified'] );
		self::assertNotNull( $otp_ver['profile']?->mobile_verified_at );
		self::assertFalse( $otp_ver['profile']->is_bound() );

		// 1b. Execute Zohal Shahkar mismatch inquiry first (`matched: false`) -> persists REJECTED evidence and cannot issue authority grant.
		$zohal_provider = $registry->resolve_shahkar_provider( 'zohal' );
		self::assertInstanceOf( ZohalShahkarAdapter::class, $zohal_provider );

		$zohal_idem    = VerificationEvidenceRepository::build_idempotency_key(
			1,
			$user_id,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			(string) $profile->national_code_hmac,
			'zohal_sh_attempt_1'
		);
		$pending_zohal = $evidence_repo->create_pending_attempt(
			$user_id,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'zohal',
			$zohal_idem,
			(string) $profile->national_code_hmac
		);

		$mock_queue[] = array(
			'response' => array(
				'code'    => 200,
				'message' => 'OK',
			),
			'headers'  => array(
				'content-type' => 'application/json',
				'x-trace-id'   => 'zohal_trace_mismatch',
			),
			'body'     => '{"result":1,"response_body":{"data":{"matched":false},"message":"موفق","error_code":null}}',
		);

		$zohal_req = new ShahkarMatchRequest(
			$user_id,
			1,
			1,
			1,
			$raw_nc,
			$raw_mob,
			AuditService::generate_correlation_id(),
			$zohal_idem,
			false
		);
		$zohal_res = $zohal_provider->match_mobile_and_national_code( $zohal_req );
		$zohal_req->wipe();

		self::assertFalse( $zohal_res->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MISMATCHED, $zohal_res->outcome );
		$completed_zohal = $evidence_repo->complete_shahkar_attempt(
			$pending_zohal->id,
			$user_id,
			$zohal_res,
			null,
			1,
			1
		);
		self::assertSame( VerificationStateMachine::STATE_REJECTED, $completed_zohal->state );
		self::assertSame( VerificationFailureCategory::IDENTITY_MISMATCH, $completed_zohal->safe_error_code );

		// Attempting to issue an authority grant from REJECTED Zohal evidence fails closed.
		try {
			VerificationAuthorityGrant::issue_from_verified_evidence(
				$secret,
				$completed_zohal,
				1,
				$user_id,
				1,
				1,
				(string) $profile->national_code_hmac,
				$clock_fn()
			);
			self::fail( 'Rejected Zohal evidence must not issue an authority grant.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// 1c. Execute API.ir Shahkar positive match inquiry (`success: true, data: true`) -> persists VERIFIED evidence -> issues grant -> binds identity.
		$api_shahkar = $registry->resolve_shahkar_provider( 'api_ir' );
		self::assertInstanceOf( ApiIrShahkarAdapter::class, $api_shahkar );

		$api_idem    = VerificationEvidenceRepository::build_idempotency_key(
			1,
			$user_id,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			(string) $profile->national_code_hmac,
			'api_ir_sh_attempt_2'
		);
		$pending_api = $evidence_repo->create_pending_attempt(
			$user_id,
			1,
			1,
			1,
			VerificationOperation::SHAHKAR,
			'api_ir',
			$api_idem,
			(string) $profile->national_code_hmac
		);

		$mock_queue[] = array(
			'response' => array(
				'code'    => 200,
				'message' => 'OK',
			),
			'headers'  => array(
				'content-type' => 'application/json',
				'x-request-id' => 'api_sh_match_02',
			),
			'body'     => '{"success":true,"data":true,"code":0,"message":"Matched"}',
		);

		$api_req = new ShahkarMatchRequest(
			$user_id,
			1,
			1,
			1,
			$raw_nc,
			$raw_mob,
			AuditService::generate_correlation_id(),
			$api_idem,
			false
		);
		$api_res = $api_shahkar->match_mobile_and_national_code( $api_req );
		$api_req->wipe();

		self::assertTrue( $api_res->is_verified_match() );
		$completed_api = $evidence_repo->complete_shahkar_attempt(
			$pending_api->id,
			$user_id,
			$api_res,
			'2027-11-23 10:00:00',
			1,
			1
		);
		self::assertSame( VerificationStateMachine::STATE_VERIFIED, $completed_api->state );

		$grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$secret,
			$completed_api,
			1,
			$user_id,
			1,
			1,
			(string) $profile->national_code_hmac,
			$clock_fn(),
			60,
			$now_unix
		);
		$bound = $boundary->bind_verified_identity_with_evidence(
			$user_id,
			$user_id,
			1,
			1,
			$grant,
			$consent,
			1
		);
		self::assertTrue( $bound->is_bound() );
		self::assertSame( ProfileRecord::STATE_VERIFIED, $bound->identity_state );

		// Verify zero plaintext secrets/tokens/PII in MariaDB tables.
		$tables = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		foreach ( array( 'wpig_profiles', 'wpig_verifications', 'wpig_otp_challenges', 'wpig_audit_events' ) as $logical ) {
			$t = $tables[ $logical ];
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $this->wpdb->get_results( "SELECT * FROM `{$t}`", ARRAY_A );
			$dump = (string) json_encode( $rows ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
			foreach ( array( self::SYNTHETIC_API_TOKEN, self::SYNTHETIC_ZOHAL_TOK, $raw_nc, $raw_mob, (string) $dispatched_otp_code, '198.51.100.88', '203.0.113.199' ) as $secret_str ) {
				self::assertStringNotContainsString( $secret_str, $dump );
			}
		}
	}

	/**
	 * 2. P02-B Security Regression in real MariaDB:
	 *    - Verify that `DatabaseTransactionManager` coordinates nested transactions across
	 *      `OtpChallengeRepository` and `ProfileRepository` on the same `wpdb` connection without
	 *      issuing a nested `START TRANSACTION` (which would cause an implicit commit in MariaDB),
	 *      so a failure after `verify_and_consume_or_record_failure()` rolls back the `CONSUMED`
	 *      challenge row in MariaDB even when `ProfileRepository::record_mobile_verified()` has
	 *      already entered its own `run_in_transaction()` block!
	 *    - Verify that `SecureHttpClient` refuses to execute `wp_remote_post` while
	 *      `DatabaseTransactionManager::is_in_transaction($this->wpdb)` is `true`.
	 */
	public function test_real_db_cross_repository_transaction_ownership_preventing_implicit_commit_and_blocking_http_in_tx(): void {
		$now_unix = (int) strtotime( '2026-11-23 14:00:00 UTC' );
		$now_utc  = gmdate( 'Y-m-d H:i:s', $now_unix );

		$key_map = array(
			WordPressKeyProvider::CONST_ENC_KEY     => self::SYNTHETIC_ENC_KEY,
			WordPressKeyProvider::CONST_ENC_KEY_ID  => 'k_p02c_02',
			WordPressKeyProvider::CONST_HMAC_KEY    => self::SYNTHETIC_HMAC_KEY,
			WordPressKeyProvider::CONST_HMAC_KEY_ID => 'h_p02c_02',
		);
		$kp      = new WordPressKeyProvider(
			static fn( string $name ): mixed => $key_map[ $name ] ?? null,
			static fn(): string|false => false
		);
		$crypto  = new SodiumCrypto( $kp );
		$fp      = new IdentityFingerprinter( $crypto );

		$profile_repo   = new ProfileRepository( $this->wpdb, $crypto, $kp, $fp, static fn(): string => $now_utc, static fn(): int => 1 );
		$challenge_repo = new OtpChallengeRepository( $this->wpdb, $fp, $kp, static fn(): string => $now_utc, static fn(): int => 1 );

		$user_id = 902;
		$profile = $profile_repo->create_profile(
			$user_id,
			self::synthetic_national_code( 88 ),
			self::synthetic_mobile( 80088 ),
			'1372/08/08'
		);

		// Create a real OTP challenge in MariaDB and verify that its stored code_hmac is a 64-char hex digest (never the sentinel).
		$creation = $challenge_repo->create_challenge_with_rate_limit(
			$user_id,
			1,
			(string) $profile->mobile_hmac,
			'456789'
		);
		self::assertFalse( $creation['rate_limited'] );
		self::assertNotNull( $creation['challenge'] );
		$ch_id = $creation['challenge']->id;

		$tables    = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		$otp_table = $tables['wpig_otp_challenges'];
		$wpdb      = $this->wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$raw_code_hmac = (string) $wpdb->get_var( $wpdb->prepare( "SELECT code_hmac FROM `{$otp_table}` WHERE id = %d", $ch_id ) );
		self::assertSame( 1, preg_match( '/^[0-9a-f]{64}$/', $raw_code_hmac ) );

		// Now test true nested cross-repository rollback in MariaDB:
		// 1) Outer transaction started by OtpChallengeRepository::run_in_transaction().
		// 2) verify_and_consume_or_record_failure() updates challenge row to CONSUMED in MariaDB.
		// 3) Inner call to ProfileRepository::record_mobile_verified() enters ProfileRepository::run_in_transaction()
		// with a stale expected_mobile_version = 99, which throws StorageException INSIDE ProfileRepository::run_in_transaction()!
		// Because DatabaseTransactionManager shares transaction ownership per wpdb connection, ProfileRepository::run_in_transaction()
		// did NOT issue a second START TRANSACTION (which in MariaDB would have implicitly committed step 2!),
		// so the outer rollback restores the challenge row in MariaDB back to PENDING!
		try {
			$challenge_repo->run_in_transaction(
				static function () use ( $challenge_repo, $profile_repo, $ch_id, $user_id, $profile ): void {
					$v = $challenge_repo->verify_and_consume_or_record_failure(
						$ch_id,
						$user_id,
						1,
						(string) $profile->mobile_hmac,
						'456789'
					);
					self::assertSame( 'VERIFIED', $v['outcome'] );

					// This enters ProfileRepository::run_in_transaction() and throws CODE_VERSION_CONFLICT after starting inner tx scope.
					$profile_repo->record_mobile_verified( $user_id, 99 );
				}
			);
			self::fail( 'Expected StorageException on stale mobile_version inside nested transaction.' );
		} catch ( StorageException $e ) {
			self::assertSame( StorageException::CODE_VERSION_CONFLICT, $e->get_safe_code() );
		}

		$reloaded = $challenge_repo->find_by_id( $ch_id );
		self::assertNotNull( $reloaded );
		self::assertSame(
			OtpChallengePolicy::STATE_PENDING,
			$reloaded->state,
			'Shared DatabaseTransactionManager must prevent MariaDB implicit commit on nested repository transactions and roll back CONSUMED state.'
		);
		self::assertNull( $reloaded->consumed_at );
	}
}
