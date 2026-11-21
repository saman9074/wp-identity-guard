<?php
/**
 * Unit tests for Phase P02-A: Verification Domain, Evidence Model, Provider Contracts,
 * OTP Challenge Policy, and Trusted Identity Binding (`P01-REV-001`).
 *
 * Uses strictly synthetic test vectors constructed at runtime so no literal PII
 * or mobile strings appear in source files.
 *
 * @package WPIG\Tests\Unit
 */

declare(strict_types=1);

namespace WPIG\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WPIG\Audit\AuditService;
use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Contracts\ShahkarProviderInterface;
use WPIG\Privacy\ConsentRecord;
use WPIG\Privacy\ConsentRepository;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\ValidationException;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Security\WordPressKeyProvider;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\StorageException;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationEvidenceRecord;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationOperation;
use WPIG\Verification\VerificationStateMachine;

/**
 * Verifies all 14 Section 9 unit-test requirements for Phase P02-A.
 */
final class VerificationDomainAndContractsTest extends TestCase {

	private const SYNTHETIC_ENC_KEY  = 'hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
	private const SYNTHETIC_HMAC_KEY = 'hex:a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0';

	/**
	 * Build a synthetic 10-digit Iranian national code with a valid mod-11 checksum at runtime.
	 *
	 * @param int $seed Seed (`1..999`).
	 */
	private static function synthetic_national_code( int $seed = 1 ): string {
		$prefix9 = str_pad( (string) ( 10000000 + $seed ), 9, '0', STR_PAD_LEFT );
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
	 * Build a synthetic `VerificationEvidenceRecord`.
	 *
	 * @param array<string,mixed> $overrides Field overrides.
	 */
	private static function make_evidence_record( array $overrides = array() ): VerificationEvidenceRecord {
		$defaults = array(
			'id'                 => 55,
			'blog_id'            => 1,
			'wp_user_id'         => 42,
			'identity_version'   => 2,
			'mobile_version'     => 3,
			'card_version'       => 1,
			'subject_hmac'       => str_repeat( 'a', 64 ),
			'idempotency_key'    => str_repeat( 'f', 64 ),
			'operation'          => VerificationOperation::SHAHKAR,
			'provider'           => 'api_ir',
			'state'              => VerificationStateMachine::STATE_VERIFIED,
			'safe_error_code'    => null,
			'http_status'        => 200,
			'provider_reference' => 'ref_shahkar_001',
			'latency_ms'         => 185,
			'requested_at'       => '2026-11-20 10:00:00',
			'completed_at'       => '2026-11-20 10:00:01',
			'expires_at'         => '2026-12-20 10:00:00',
		);
		$merged   = array_merge( $defaults, $overrides );

		return new VerificationEvidenceRecord(
			(int) $merged['id'],
			(int) $merged['blog_id'],
			(int) $merged['wp_user_id'],
			(int) $merged['identity_version'],
			(int) $merged['mobile_version'],
			(int) $merged['card_version'],
			isset( $merged['subject_hmac'] ) && is_string( $merged['subject_hmac'] ) ? $merged['subject_hmac'] : null,
			(string) $merged['idempotency_key'],
			(string) $merged['operation'],
			(string) $merged['provider'],
			(string) $merged['state'],
			isset( $merged['safe_error_code'] ) && is_string( $merged['safe_error_code'] ) ? $merged['safe_error_code'] : null,
			isset( $merged['http_status'] ) && is_int( $merged['http_status'] ) ? $merged['http_status'] : null,
			isset( $merged['provider_reference'] ) && is_string( $merged['provider_reference'] ) ? $merged['provider_reference'] : null,
			isset( $merged['latency_ms'] ) && is_int( $merged['latency_ms'] ) ? $merged['latency_ms'] : null,
			(string) $merged['requested_at'],
			isset( $merged['completed_at'] ) && is_string( $merged['completed_at'] ) ? $merged['completed_at'] : null,
			isset( $merged['expires_at'] ) && is_string( $merged['expires_at'] ) ? $merged['expires_at'] : null
		);
	}

	/**
	 * 1. Verification operations and attempt state transitions allow valid transitions and reject invalid transitions fail-closed.
	 */
	public function test_verification_operations_and_state_machine_transitions(): void {
		foreach ( VerificationOperation::all() as $op ) {
			self::assertTrue( VerificationOperation::is_valid( $op ) );
			VerificationOperation::assert_valid( $op );
		}
		self::assertFalse( VerificationOperation::is_valid( 'arbitrary_op' ) );
		self::assertTrue( VerificationOperation::requires_subject_hmac( VerificationOperation::SHAHKAR ) );
		self::assertTrue( VerificationOperation::requires_subject_hmac( VerificationOperation::OTP_SEND ) );
		self::assertTrue( VerificationOperation::requires_subject_hmac( VerificationOperation::OTP_VERIFY ) );
		self::assertFalse( VerificationOperation::requires_subject_hmac( VerificationOperation::CARD_MATCH ) );

		// Allowed transitions from PENDING.
		$valid_from_pending = array(
			VerificationStateMachine::STATE_VERIFIED,
			VerificationStateMachine::STATE_REJECTED,
			VerificationStateMachine::STATE_UNAVAILABLE,
			VerificationStateMachine::STATE_INVALID_INPUT,
			VerificationStateMachine::STATE_EXPIRED,
			VerificationStateMachine::STATE_REVIEW_REQUIRED,
		);
		foreach ( $valid_from_pending as $target ) {
			self::assertTrue(
				VerificationStateMachine::can_transition_attempt(
					VerificationStateMachine::STATE_PENDING,
					$target
				)
			);
			VerificationStateMachine::assert_can_transition_attempt(
				VerificationStateMachine::STATE_PENDING,
				$target
			);
		}

		// Allowed transitions from VERIFIED -> EXPIRED or REVIEW_REQUIRED.
		self::assertTrue(
			VerificationStateMachine::can_transition_attempt(
				VerificationStateMachine::STATE_VERIFIED,
				VerificationStateMachine::STATE_EXPIRED
			)
		);
		self::assertTrue(
			VerificationStateMachine::can_transition_attempt(
				VerificationStateMachine::STATE_VERIFIED,
				VerificationStateMachine::STATE_REVIEW_REQUIRED
			)
		);

		// Disallowed transitions: terminal failure states can NEVER transition to VERIFIED.
		$terminal_failures = array(
			VerificationStateMachine::STATE_REJECTED,
			VerificationStateMachine::STATE_UNAVAILABLE,
			VerificationStateMachine::STATE_INVALID_INPUT,
			VerificationStateMachine::STATE_EXPIRED,
		);
		foreach ( $terminal_failures as $terminal ) {
			self::assertTrue( VerificationStateMachine::is_terminal_failure_state( $terminal ) );
			self::assertFalse( VerificationStateMachine::can_authorize_binding( $terminal ) );
			self::assertFalse(
				VerificationStateMachine::can_transition_attempt(
					$terminal,
					VerificationStateMachine::STATE_VERIFIED
				)
			);

			try {
				VerificationStateMachine::assert_can_transition_attempt(
					$terminal,
					VerificationStateMachine::STATE_VERIFIED
				);
				self::fail( "Expected StorageException for invalid transition {$terminal} -> VERIFIED." );
			} catch ( StorageException $e ) {
				self::assertSame( StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION, $e->get_safe_code() );
			}
		}

		// PENDING cannot authorize binding directly.
		self::assertFalse( VerificationStateMachine::can_authorize_binding( VerificationStateMachine::STATE_PENDING ) );
		self::assertTrue( VerificationStateMachine::can_authorize_binding( VerificationStateMachine::STATE_VERIFIED ) );
	}

	/**
	 * 2. Failure category classification, retryability, and deterministic target state mapping.
	 */
	public function test_failure_categories_retryability_and_state_mapping(): void {
		// Retryable failure categories.
		$retryable = array(
			VerificationFailureCategory::RATE_LIMITED,
			VerificationFailureCategory::PROVIDER_TIMEOUT,
			VerificationFailureCategory::PROVIDER_UNAVAILABLE,
		);
		foreach ( $retryable as $cat ) {
			self::assertTrue( VerificationFailureCategory::is_valid( $cat ) );
			self::assertTrue( VerificationFailureCategory::is_retryable( $cat ) );
			self::assertSame(
				VerificationStateMachine::STATE_UNAVAILABLE,
				VerificationFailureCategory::to_verification_state( $cat )
			);
		}

		// Non-retryable failure categories and their target states.
		$non_retryable_map = array(
			VerificationFailureCategory::IDENTITY_MISMATCH => VerificationStateMachine::STATE_REJECTED,
			VerificationFailureCategory::OTP_INVALID_CODE  => VerificationStateMachine::STATE_REJECTED,
			VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED => VerificationStateMachine::STATE_REJECTED,
			VerificationFailureCategory::INVALID_INPUT     => VerificationStateMachine::STATE_INVALID_INPUT,
			VerificationFailureCategory::OTP_EXPIRED       => VerificationStateMachine::STATE_EXPIRED,
			VerificationFailureCategory::VERSION_SUPERSEDED => VerificationStateMachine::STATE_EXPIRED,
			VerificationFailureCategory::IDENTITY_CONFLICT => VerificationStateMachine::STATE_REVIEW_REQUIRED,
			VerificationFailureCategory::PROVIDER_AUTH_FAILED => VerificationStateMachine::STATE_UNAVAILABLE,
			VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED => VerificationStateMachine::STATE_UNAVAILABLE,
			VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE => VerificationStateMachine::STATE_UNAVAILABLE,
		);

		foreach ( $non_retryable_map as $cat => $expected_state ) {
			self::assertFalse( VerificationFailureCategory::is_retryable( $cat ) );
			self::assertSame( $expected_state, VerificationFailureCategory::to_verification_state( $cat ) );
			self::assertNotSame( VerificationStateMachine::STATE_VERIFIED, $expected_state );
		}

		// NONE cannot map to a failure verification state.
		try {
			VerificationFailureCategory::to_verification_state( VerificationFailureCategory::NONE );
			self::fail( 'Expected ValidationException when mapping NONE to failure state.' );
		} catch ( ValidationException $e ) {
			self::assertSame( ValidationException::CODE_INVALID_AUDIT_METADATA, $e->get_safe_code() );
		}
	}

	/**
	 * 3. Provider-neutral ShahkarMatchResult mapping: transport HTTP 200 without strict boolean true fails closed,
	 *    and malformed responses or sensitive references never produce VERIFIED.
	 */
	public function test_shahkar_provider_result_mapping_and_malformed_response_fail_closed(): void {
		$corr_id = AuditService::generate_correlation_id();

		// Authoritative MATCHED.
		$matched = ShahkarMatchResult::from_normalized_provider_response(
			'api_ir',
			$corr_id,
			200,
			true,
			null,
			'shahkar_ref_100',
			140
		);
		self::assertTrue( $matched->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MATCHED, $matched->outcome );
		self::assertSame( VerificationStateMachine::STATE_VERIFIED, $matched->target_state );
		self::assertSame( VerificationFailureCategory::NONE, $matched->failure_category );
		self::assertFalse( $matched->retryable );

		// Authoritative MISMATCHED.
		$mismatched = ShahkarMatchResult::from_normalized_provider_response(
			'zohal',
			$corr_id,
			200,
			false,
			null,
			'zohal_ref_200',
			190
		);
		self::assertFalse( $mismatched->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MISMATCHED, $mismatched->outcome );
		self::assertSame( VerificationStateMachine::STATE_REJECTED, $mismatched->target_state );
		self::assertSame( VerificationFailureCategory::IDENTITY_MISMATCH, $mismatched->failure_category );
		self::assertFalse( $mismatched->retryable );

		// Transport HTTP 200 with non-boolean match flags MUST fail closed to INDETERMINATE / PROVIDER_MALFORMED_RESPONSE.
		$malformed_flags = array( null, 'true', '1', 1, 0, array( 'matched' => true ) );
		foreach ( $malformed_flags as $bad_flag ) {
			$res = ShahkarMatchResult::from_normalized_provider_response(
				'api_ir',
				$corr_id,
				200,
				$bad_flag,
				null,
				'ref_bad'
			);
			self::assertFalse( $res->is_verified_match() );
			self::assertSame( ShahkarMatchResult::OUTCOME_INDETERMINATE, $res->outcome );
			self::assertSame( VerificationStateMachine::STATE_UNAVAILABLE, $res->target_state );
			self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $res->failure_category );
		}

		// HTTP status error mappings (timeout=null, 401/403, 402, 429, 503) even if match flag were true!
		$http_cases = array(
			array( null, VerificationFailureCategory::PROVIDER_TIMEOUT, true ),
			array( 401, VerificationFailureCategory::PROVIDER_AUTH_FAILED, false ),
			array( 403, VerificationFailureCategory::PROVIDER_AUTH_FAILED, false ),
			array( 402, VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED, false ),
			array( 429, VerificationFailureCategory::RATE_LIMITED, true ),
			array( 503, VerificationFailureCategory::PROVIDER_UNAVAILABLE, true ),
		);
		foreach ( $http_cases as list( $status, $expected_cat, $expected_retry ) ) {
			$res = ShahkarMatchResult::from_normalized_provider_response(
				'zohal',
				$corr_id,
				$status,
				true
			);
			self::assertFalse( $res->is_verified_match() );
			self::assertSame( ShahkarMatchResult::OUTCOME_INDETERMINATE, $res->outcome );
			self::assertSame( VerificationStateMachine::STATE_UNAVAILABLE, $res->target_state );
			self::assertSame( $expected_cat, $res->failure_category );
			self::assertSame( $expected_retry, $res->retryable );
		}

		// Sensitive PII or raw JSON in provider_reference fails closed to PROVIDER_MALFORMED_RESPONSE and drops the reference.
		$leaked_mobile_ref = 'ref_' . self::synthetic_mobile( 77 );
		$res_leaked        = ShahkarMatchResult::from_normalized_provider_response(
			'api_ir',
			$corr_id,
			200,
			true,
			null,
			$leaked_mobile_ref
		);
		self::assertFalse( $res_leaked->is_verified_match() );
		self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $res_leaked->failure_category );
		self::assertNull( $res_leaked->provider_reference );
	}

	/**
	 * 4. Request DTOs and provider interfaces enforce redaction, serialization prevention, and untrusted OTP delivery boundary.
	 */
	public function test_provider_contracts_request_redaction_and_otp_delivery_non_authority(): void {
		$corr_id = AuditService::generate_correlation_id();
		$nc      = self::synthetic_national_code( 12 );
		$mob     = self::synthetic_mobile( 12 );
		$idem    = VerificationEvidenceRepository::build_idempotency_key(
			1,
			42,
			VerificationOperation::SHAHKAR,
			1,
			1,
			1,
			str_repeat( 'c', 64 ),
			$corr_id
		);

		$shahkar_req = new ShahkarMatchRequest(
			42,
			1,
			1,
			1,
			$nc,
			$mob,
			$corr_id,
			$idem,
			true
		);

		self::assertSame( SensitiveValue::REDACTED, (string) $shahkar_req );
		$debug = $shahkar_req->__debugInfo();
		self::assertSame( SensitiveValue::REDACTED, $debug['national_code'] );
		self::assertSame( SensitiveValue::REDACTED, $debug['mobile'] );

		try {
			$shahkar_req->jsonSerialize();
			self::fail( 'Expected ValidationException on ShahkarMatchRequest JSON serialization.' );
		} catch ( ValidationException $e ) {
			self::assertSame( ValidationException::CODE_INVALID_AUDIT_METADATA, $e->get_safe_code() );
		}

		$otp_code = OtpChallengePolicy::generate_code( 6 );
		$otp_req  = new OtpDeliveryRequest(
			7,
			42,
			1,
			1,
			$mob,
			$otp_code,
			$corr_id,
			120,
			true
		);

		self::assertSame( SensitiveValue::REDACTED, (string) $otp_req );
		$otp_debug = $otp_req->__debugInfo();
		self::assertSame( SensitiveValue::REDACTED, $otp_debug['mobile'] );
		self::assertSame( SensitiveValue::REDACTED, $otp_debug['otp_code'] );

		// Mock implementations of OtpDeliveryProviderInterface and ShahkarProviderInterface.
		$otp_provider = new class() implements OtpDeliveryProviderInterface {
			/**
			 * Get provider slug.
			 */
			public function get_provider_slug(): string {
				return 'sandbox_sms';
			}

			/**
			 * Get provider display name.
			 */
			public function get_provider_display_name(): string {
				return 'Sandbox SMS';
			}

			/**
			 * Check whether configured.
			 */
			public function is_configured(): bool {
				return true;
			}

			/**
			 * Deliver OTP.
			 *
			 * @param OtpDeliveryRequest $request Request.
			 */
			public function deliver_otp( OtpDeliveryRequest $request ): OtpDeliveryResult {
				return OtpDeliveryResult::delivered(
					$this->get_provider_slug(),
					$request->correlation_id,
					200,
					'sms_msg_01',
					50
				);
			}
		};

		$shahkar_provider = new class() implements ShahkarProviderInterface {
			/**
			 * Get provider slug.
			 */
			public function get_provider_slug(): string {
				return 'api_ir';
			}

			/**
			 * Get provider display name.
			 */
			public function get_provider_display_name(): string {
				return 'API.ir Shahkar';
			}

			/**
			 * Check whether configured.
			 */
			public function is_configured(): bool {
				return true;
			}

			/**
			 * Match mobile and national code.
			 *
			 * @param ShahkarMatchRequest $request Request.
			 */
			public function match_mobile_and_national_code( ShahkarMatchRequest $request ): ShahkarMatchResult {
				return ShahkarMatchResult::matched(
					$this->get_provider_slug(),
					$request->correlation_id,
					200,
					'sh_msg_01',
					95
				);
			}
		};

		$otp_res = $otp_provider->deliver_otp( $otp_req );
		self::assertTrue( $otp_res->is_delivered() );
		self::assertFalse( $otp_res->can_authorize_identity_binding() );

		$sh_res = $shahkar_provider->match_mobile_and_national_code( $shahkar_req );
		self::assertTrue( $sh_res->is_verified_match() );

		$otp_req->wipe();
		$shahkar_req->wipe();
		self::assertTrue( $otp_req->mobile->is_wiped() );
		self::assertTrue( $otp_req->otp_code->is_wiped() );
		self::assertTrue( $shahkar_req->national_code->is_wiped() );
		self::assertTrue( $shahkar_req->mobile->is_wiped() );
	}

	/**
	 * 5. VerificationEvidenceRecord and VerificationAuthorityGrant::issue_from_verified_evidence()
	 *    reject expired evidence, stale identity_version, stale mobile_version, wrong user,
	 *    wrong blog, wrong operation, pending/failed state, and mismatched national_code_hmac (P01-REV-001).
	 */
	public function test_evidence_validation_and_grant_issuance_reject_stale_expired_or_mismatched_evidence(): void {
		$secret  = random_bytes( 32 );
		$nc_hmac = str_repeat( 'a', 64 );
		$now_utc = '2026-11-20 12:00:00';

		$valid_evidence = self::make_evidence_record();
		self::assertTrue(
			$valid_evidence->is_valid_authoritative_shahkar_evidence_for(
				1,
				42,
				2,
				3,
				$nc_hmac,
				$now_utc
			)
		);

		$grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$secret,
			$valid_evidence,
			1,
			42,
			2,
			3,
			$nc_hmac,
			$now_utc,
			60,
			1795176000
		);
		self::assertSame( 55, $grant->verification_evidence_id );

		// Safe summary omits raw subject_hmac.
		$summary = $valid_evidence->to_safe_summary_array();
		self::assertArrayNotHasKey( 'subject_hmac', $summary );
		self::assertSame( 55, $summary['id'] );

		// Adversarial rejection cases for issue_from_verified_evidence.
		$rejection_cases = array(
			'pending_state'       => array(
				'evidence' => self::make_evidence_record( array( 'state' => VerificationStateMachine::STATE_PENDING ) ),
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'rejected_state'      => array(
				'evidence' => self::make_evidence_record(
					array(
						'state'           => VerificationStateMachine::STATE_REJECTED,
						'safe_error_code' => VerificationFailureCategory::IDENTITY_MISMATCH,
					)
				),
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'expired_evidence'    => array(
				'evidence' => self::make_evidence_record( array( 'expires_at' => '2026-11-20 11:59:59' ) ),
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'stale_identity_ver'  => array(
				'evidence' => $valid_evidence,
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 3,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'stale_mobile_ver'    => array(
				'evidence' => $valid_evidence,
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 4,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'wrong_user_id'       => array(
				'evidence' => $valid_evidence,
				'blog_id'  => 1,
				'user_id'  => 99,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'wrong_blog_id'       => array(
				'evidence' => $valid_evidence,
				'blog_id'  => 2,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'wrong_operation_otp' => array(
				'evidence' => self::make_evidence_record( array( 'operation' => VerificationOperation::OTP_VERIFY ) ),
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => $nc_hmac,
				'now_utc'  => $now_utc,
			),
			'mismatched_nc_hmac'  => array(
				'evidence' => $valid_evidence,
				'blog_id'  => 1,
				'user_id'  => 42,
				'id_ver'   => 2,
				'mob_ver'  => 3,
				'nc_hmac'  => str_repeat( 'b', 64 ),
				'now_utc'  => $now_utc,
			),
		);

		foreach ( $rejection_cases as $label => $case ) {
			try {
				VerificationAuthorityGrant::issue_from_verified_evidence(
					$secret,
					$case['evidence'],
					$case['blog_id'],
					$case['user_id'],
					$case['id_ver'],
					$case['mob_ver'],
					$case['nc_hmac'],
					$case['now_utc']
				);
				self::fail( "Expected AuthorizationException for adversarial case: {$label}" );
			} catch ( AuthorizationException $e ) {
				self::assertSame(
					AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED,
					$e->get_safe_code(),
					"Unexpected error code for case {$label}"
				);
			}
		}
	}

	/**
	 * 6. OTP challenge policy: CSPRNG generation, constant-time keyed HMAC verification,
	 *    one-time consumption state transitions, and resend cooldown / hourly rate limits.
	 */
	public function test_otp_challenge_policy_crypto_hmac_transitions_and_rate_limiting(): void {
		$cfg_map = array(
			'WPIG_ENC_KEY'     => self::SYNTHETIC_ENC_KEY,
			'WPIG_ENC_KEY_ID'  => 'k_p02_01',
			'WPIG_HMAC_KEY'    => self::SYNTHETIC_HMAC_KEY,
			'WPIG_HMAC_KEY_ID' => 'h_p02_01',
		);
		$kp      = new WordPressKeyProvider(
			static fn( string $n ): mixed => $cfg_map[ $n ] ?? null,
			static fn(): string|false => false
		);
		$crypto  = new SodiumCrypto( $kp );
		$fp      = new IdentityFingerprinter( $crypto );

		$code = OtpChallengePolicy::generate_code( 6 );
		$raw  = $code->reveal();
		self::assertSame( 1, preg_match( '/^\d{6}$/', $raw ) );

		$challenge_id = 101;
		$user_id      = 42;
		$code_hmac    = OtpChallengePolicy::compute_code_hmac( $fp, $challenge_id, $user_id, $code );
		self::assertSame( 64, strlen( $code_hmac ) );

		// Correct code (including Persian digits) verifies true.
		$persian_code = strtr(
			$raw,
			array(
				'0' => '۰',
				'1' => '۱',
				'2' => '۲',
				'3' => '۳',
				'4' => '۴',
				'5' => '۵',
				'6' => '۶',
				'7' => '۷',
				'8' => '۸',
				'9' => '۹',
			)
		);
		self::assertTrue(
			OtpChallengePolicy::verify_code_constant_time( $fp, $code_hmac, $challenge_id, $user_id, $persian_code )
		);

		// Wrong challenge ID, wrong user ID, or wrong code fails verification.
		self::assertFalse(
			OtpChallengePolicy::verify_code_constant_time( $fp, $code_hmac, $challenge_id + 1, $user_id, $code )
		);
		self::assertFalse(
			OtpChallengePolicy::verify_code_constant_time( $fp, $code_hmac, $challenge_id, $user_id + 1, $code )
		);
		$wrong_code = '000000' === $raw ? '999999' : '000000';
		self::assertFalse(
			OtpChallengePolicy::verify_code_constant_time( $fp, $code_hmac, $challenge_id, $user_id, $wrong_code )
		);
		$code->wipe();

		// One-time consumption state machine: only PENDING can transition; CONSUMED/EXPIRED/LOCKED/SUPERSEDED are terminal.
		self::assertTrue( OtpChallengePolicy::can_transition( OtpChallengePolicy::STATE_PENDING, OtpChallengePolicy::STATE_CONSUMED ) );
		self::assertTrue( OtpChallengePolicy::can_transition( OtpChallengePolicy::STATE_PENDING, OtpChallengePolicy::STATE_LOCKED ) );
		self::assertTrue( OtpChallengePolicy::can_transition( OtpChallengePolicy::STATE_PENDING, OtpChallengePolicy::STATE_EXPIRED ) );
		self::assertTrue( OtpChallengePolicy::can_transition( OtpChallengePolicy::STATE_PENDING, OtpChallengePolicy::STATE_SUPERSEDED ) );

		foreach ( array( OtpChallengePolicy::STATE_CONSUMED, OtpChallengePolicy::STATE_EXPIRED, OtpChallengePolicy::STATE_LOCKED, OtpChallengePolicy::STATE_SUPERSEDED ) as $terminal ) {
			self::assertFalse( OtpChallengePolicy::can_transition( $terminal, OtpChallengePolicy::STATE_CONSUMED ) );
			self::assertFalse( OtpChallengePolicy::can_transition( $terminal, OtpChallengePolicy::STATE_PENDING ) );
		}

		// Rate limit & resend cooldown evaluation.
		self::assertSame(
			VerificationFailureCategory::NONE,
			OtpChallengePolicy::evaluate_rate_limit( null, 0, 0, 5, 15, 60 )
		);
		self::assertSame(
			VerificationFailureCategory::RATE_LIMITED,
			OtpChallengePolicy::evaluate_rate_limit( 35, 1, 1, 5, 15, 60 )
		);
		self::assertSame(
			VerificationFailureCategory::RATE_LIMITED,
			OtpChallengePolicy::evaluate_rate_limit( 120, 5, 2, 5, 15, 60 )
		);
		self::assertSame(
			VerificationFailureCategory::RATE_LIMITED,
			OtpChallengePolicy::evaluate_rate_limit( 120, 2, 15, 5, 15, 60 )
		);
	}

	/**
	 * 7. ProfileAccessBoundary::bind_verified_identity_with_evidence() rejects binding when
	 *    authority grant lacks a persisted verification_evidence_id or when persisted evidence is missing (P01-REV-001).
	 */
	public function test_boundary_requires_persisted_evidence_when_enforcing_p01_rev_001(): void {
		$cfg_map = array(
			'WPIG_ENC_KEY'     => self::SYNTHETIC_ENC_KEY,
			'WPIG_ENC_KEY_ID'  => 'k_p02_01',
			'WPIG_HMAC_KEY'    => self::SYNTHETIC_HMAC_KEY,
			'WPIG_HMAC_KEY_ID' => 'h_p02_01',
		);
		$kp      = new WordPressKeyProvider(
			static fn( string $n ): mixed => $cfg_map[ $n ] ?? null,
			static fn(): string|false => false
		);
		$crypto  = new SodiumCrypto( $kp );
		$fp      = new IdentityFingerprinter( $crypto );
		$wpdb    = new class() extends \wpdb {
			/**
			 * Return a synthetic active consent row for wpig_consents and empty results for wpig_profiles / wpig_verifications.
			 *
			 * @param string|null $query  SQL query.
			 * @param string      $output Output format.
			 * @return array<int,mixed>
			 */
			public function get_results( $query = null, $output = ARRAY_A ) {
				unset( $output );
				if ( is_string( $query ) && str_contains( $query, 'wpig_consents' ) ) {
					return array(
						array(
							'id'             => 1,
							'wp_user_id'     => 42,
							'notice_version' => '1.0',
							'notice_hash'    => hash( 'sha256', 'consent_text' ),
							'purposes_json'  => '["identity_verification"]',
							'accepted_at'    => '2026-11-20 09:00:00',
							'revoked_at'     => null,
							'expires_at'     => null,
						),
					);
				}
				return array();
			}
		};

		$profile_repo  = new ProfileRepository( $wpdb, $crypto, $kp, $fp );
		$evidence_repo = new VerificationEvidenceRepository( $wpdb );
		$secret        = random_bytes( 32 );
		$now_unix      = 1795176000;
		$now_utc       = gmdate( 'Y-m-d H:i:s', $now_unix );

		$consent = new ConsentRecord(
			1,
			42,
			'1.0',
			hash( 'sha256', 'consent_text' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION ),
			'2026-11-20 09:00:00',
			null,
			null,
			1
		);

		$authorizer = new AuthorizationService(
			static fn( int $id ): bool => 42 === $id,
			static fn(): bool => false,
			static fn(): array => array( 'subscriber' ),
			static fn(): int => 1,
			static fn(): bool => false,
			static fn(): bool => true,
			static fn(): bool => false,
			AuthenticationContext::wordpress_request( static fn(): int => 42 ),
			static fn(): ?ConsentRecord => $consent
		);

		$boundary = new ProfileAccessBoundary(
			$profile_repo,
			$authorizer,
			$secret,
			static fn(): int => 1,
			null,
			static fn(): int => $now_unix,
			null,
			$evidence_repo
		);

		// A legacy grant without verification_evidence_id is rejected by bind_verified_identity_with_evidence().
		$legacy_grant = VerificationAuthorityGrant::issue( $secret, 1, 42, 1, 1, null, 60, $now_unix );
		try {
			$boundary->bind_verified_identity_with_evidence( 42, 42, 1, 1, $legacy_grant, $consent, 1 );
			self::fail( 'Expected AuthorizationException when grant has no verification_evidence_id.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}

		// Even with a grant carrying verification_evidence_id=55, when wpdb has no persisted profile/evidence row,
		// bind_verified_identity() fails closed before consuming repository state.
		$valid_evidence = self::make_evidence_record(
			array(
				'id'               => 55,
				'wp_user_id'       => 42,
				'identity_version' => 1,
				'mobile_version'   => 1,
			)
		);
		$evidence_grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$secret,
			$valid_evidence,
			1,
			42,
			1,
			1,
			str_repeat( 'a', 64 ),
			$now_utc,
			60,
			$now_unix
		);

		try {
			$boundary->bind_verified_identity_with_evidence( 42, 42, 1, 1, $evidence_grant, $consent, 1 );
			self::fail( 'Expected AuthorizationException when evidence row is not persisted in database.' );
		} catch ( AuthorizationException $e ) {
			self::assertSame( AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED, $e->get_safe_code() );
		}
	}
}
