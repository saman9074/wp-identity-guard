<?php
/**
 * Immutable DTO representing a persisted verification evidence record from `wpig_verifications`.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

/**
 * Represents a row in `{$wpdb->prefix}wpig_verifications` bound to the active site `blog_id`.
 *
 * Security Invariants (Section 5 & Finding P01-REV-001):
 * - Authoritative identity binding (`D14`) requires a persisted `VerificationEvidenceRecord`
 *   whose `operation === 'shahkar'` and `state === 'VERIFIED'`.
 * - Validates user ID, Multisite `blog_id`, `identity_version`, `mobile_version`,
 *   constant-time `subject_hmac` (`national_code_hmac`), and evidence freshness (`is_fresh()`).
 * - Contains only non-sensitive metadata and keyed HMAC digests (`DS-4`).
 */
final class VerificationEvidenceRecord {

	/**
	 * Primary key ID in `wpig_verifications` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $id;

	/**
	 * Site blog ID where this evidence record is stored (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $blog_id;

	/**
	 * Target WordPress user ID (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $wp_user_id;

	/**
	 * Captured profile `identity_version` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $identity_version;

	/**
	 * Captured profile `mobile_version` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $mobile_version;

	/**
	 * Captured profile `card_version` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $card_version;

	/**
	 * 64-char hex `subject_hmac` (`national_code_hmac` for Shahkar, `mobile_hmac` for OTP, `null` for CardMatch).
	 *
	 * @var string|null
	 */
	public readonly ?string $subject_hmac;

	/**
	 * 64-char hex idempotency key (`uq_wpig_verifications_idempotency`).
	 *
	 * @var string
	 */
	public readonly string $idempotency_key;

	/**
	 * Verification operation (`otp_send`, `otp_verify`, `shahkar`, `card_match`).
	 *
	 * @var string
	 */
	public readonly string $operation;

	/**
	 * Provider slug (`api_ir`, `zohal`, `local_otp`, etc.).
	 *
	 * @var string
	 */
	public readonly string $provider;

	/**
	 * Verification state (`PENDING`, `VERIFIED`, `REJECTED`, `UNAVAILABLE`, `INVALID_INPUT`, `EXPIRED`, `REVIEW_REQUIRED`).
	 *
	 * @var string
	 */
	public readonly string $state;

	/**
	 * Normalized safe error code (`VerificationFailureCategory::*` or `null`).
	 *
	 * @var string|null
	 */
	public readonly ?string $safe_error_code;

	/**
	 * Optional HTTP status code (`100..599`).
	 *
	 * @var int|null
	 */
	public readonly ?int $http_status;

	/**
	 * Optional sanitized provider tracking/correlation reference (`[A-Za-z0-9._:-]{1,128}`).
	 *
	 * @var string|null
	 */
	public readonly ?string $provider_reference;

	/**
	 * Optional request latency in milliseconds.
	 *
	 * @var int|null
	 */
	public readonly ?int $latency_ms;

	/**
	 * UTC timestamp when the verification attempt was initiated (`Y-m-d H:i:s`).
	 *
	 * @var string
	 */
	public readonly string $requested_at;

	/**
	 * Optional UTC timestamp when the attempt completed (`Y-m-d H:i:s`).
	 *
	 * @var string|null
	 */
	public readonly ?string $completed_at;

	/**
	 * Optional UTC timestamp when this evidence expires (`Y-m-d H:i:s`).
	 *
	 * @var string|null
	 */
	public readonly ?string $expires_at;

	/**
	 * Constructor.
	 *
	 * @param int         $id                 Row ID (`>= 1`).
	 * @param int         $blog_id            Site blog ID (`>= 1`).
	 * @param int         $wp_user_id         WordPress user ID (`>= 1`).
	 * @param int         $identity_version   Captured `identity_version` (`>= 1`).
	 * @param int         $mobile_version     Captured `mobile_version` (`>= 1`).
	 * @param int         $card_version       Captured `card_version` (`>= 1`).
	 * @param string|null $subject_hmac       Optional 64-char hex subject HMAC.
	 * @param string      $idempotency_key    64-char hex idempotency key.
	 * @param string      $operation          Verification operation slug.
	 * @param string      $provider           Provider slug.
	 * @param string      $state              Verification attempt state.
	 * @param string|null $safe_error_code    Optional normalized safe error code.
	 * @param int|null    $http_status        Optional HTTP status code.
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 * @param string      $requested_at       UTC requested timestamp.
	 * @param string|null $completed_at       Optional UTC completed timestamp.
	 * @param string|null $expires_at         Optional UTC expiry timestamp.
	 */
	public function __construct(
		int $id,
		int $blog_id,
		int $wp_user_id,
		int $identity_version,
		int $mobile_version,
		int $card_version,
		?string $subject_hmac,
		string $idempotency_key,
		string $operation,
		string $provider,
		string $state,
		?string $safe_error_code,
		?int $http_status,
		?string $provider_reference,
		?int $latency_ms,
		string $requested_at,
		?string $completed_at,
		?string $expires_at
	) {
		$this->id                 = $id;
		$this->blog_id            = max( 1, $blog_id );
		$this->wp_user_id         = $wp_user_id;
		$this->identity_version   = $identity_version;
		$this->mobile_version     = $mobile_version;
		$this->card_version       = $card_version;
		$this->subject_hmac       = $subject_hmac;
		$this->idempotency_key    = $idempotency_key;
		$this->operation          = $operation;
		$this->provider           = $provider;
		$this->state              = $state;
		$this->safe_error_code    = $safe_error_code;
		$this->http_status        = $http_status;
		$this->provider_reference = $provider_reference;
		$this->latency_ms         = $latency_ms;
		$this->requested_at       = $requested_at;
		$this->completed_at       = $completed_at;
		$this->expires_at         = $expires_at;
	}

	/**
	 * Determine whether this evidence record is in `VERIFIED` state, has a valid
	 * `completed_at` timestamp, and is not expired as of `$now_utc`.
	 *
	 * @param string $now_utc Current UTC timestamp (`Y-m-d H:i:s`).
	 */
	public function is_fresh( string $now_utc ): bool {
		if ( ! VerificationStateMachine::can_authorize_binding( $this->state ) ) {
			return false;
		}

		if ( null === $this->completed_at || '' === $this->completed_at || $this->completed_at > $now_utc ) {
			return false;
		}

		if ( null !== $this->expires_at && '' !== $this->expires_at && $this->expires_at <= $now_utc ) {
			return false;
		}

		return true;
	}

	/**
	 * Verify that this persisted evidence record is valid, fresh, authoritative Shahkar
	 * verification evidence for the specified site, user, versions, and national code HMAC (`P01-REV-001`).
	 *
	 * @param int    $expected_blog_id            Active site blog ID (`>= 1`).
	 * @param int    $expected_wp_user_id         Target WordPress user ID (`>= 1`).
	 * @param int    $expected_identity_version   Current profile `identity_version` (`>= 1`).
	 * @param int    $expected_mobile_version     Current profile `mobile_version` (`>= 1`).
	 * @param string $expected_national_code_hmac Current profile `national_code_hmac` (`64` hex chars).
	 * @param string $now_utc                     Current UTC timestamp (`Y-m-d H:i:s`).
	 */
	public function is_valid_authoritative_shahkar_evidence_for(
		int $expected_blog_id,
		int $expected_wp_user_id,
		int $expected_identity_version,
		int $expected_mobile_version,
		string $expected_national_code_hmac,
		string $now_utc
	): bool {
		if (
			$this->id < 1
			|| $expected_blog_id < 1
			|| $expected_wp_user_id < 1
			|| $expected_identity_version < 1
			|| $expected_mobile_version < 1
			|| $this->blog_id !== $expected_blog_id
			|| $this->wp_user_id !== $expected_wp_user_id
			|| VerificationOperation::SHAHKAR !== $this->operation
			|| $this->identity_version !== $expected_identity_version
			|| $this->mobile_version !== $expected_mobile_version
			|| null !== $this->safe_error_code
		) {
			return false;
		}

		if (
			null === $this->subject_hmac
			|| 1 !== preg_match( '/^[0-9a-f]{64}$/', $this->subject_hmac )
			|| 1 !== preg_match( '/^[0-9a-f]{64}$/', $expected_national_code_hmac )
			|| ! hash_equals( $this->subject_hmac, $expected_national_code_hmac )
		) {
			return false;
		}

		return $this->is_fresh( $now_utc );
	}

	/**
	 * Verify that this persisted evidence record is valid, fresh mobile OTP possession
	 * evidence (`operation === 'otp_verify'`, `state === 'VERIFIED'`) for the target user and `mobile_version`.
	 *
	 * @param int    $expected_blog_id        Active site blog ID (`>= 1`).
	 * @param int    $expected_wp_user_id     Target WordPress user ID (`>= 1`).
	 * @param int    $expected_mobile_version Current profile `mobile_version` (`>= 1`).
	 * @param string $expected_mobile_hmac    Current profile `mobile_hmac` (`64` hex chars).
	 * @param string $now_utc                 Current UTC timestamp (`Y-m-d H:i:s`).
	 */
	public function is_valid_otp_verification_evidence_for(
		int $expected_blog_id,
		int $expected_wp_user_id,
		int $expected_mobile_version,
		string $expected_mobile_hmac,
		string $now_utc
	): bool {
		if (
			$this->id < 1
			|| $expected_blog_id < 1
			|| $expected_wp_user_id < 1
			|| $expected_mobile_version < 1
			|| $this->blog_id !== $expected_blog_id
			|| $this->wp_user_id !== $expected_wp_user_id
			|| VerificationOperation::OTP_VERIFY !== $this->operation
			|| $this->mobile_version !== $expected_mobile_version
			|| null !== $this->safe_error_code
		) {
			return false;
		}

		if (
			null === $this->subject_hmac
			|| 1 !== preg_match( '/^[0-9a-f]{64}$/', $this->subject_hmac )
			|| 1 !== preg_match( '/^[0-9a-f]{64}$/', $expected_mobile_hmac )
			|| ! hash_equals( $this->subject_hmac, $expected_mobile_hmac )
		) {
			return false;
		}

		return $this->is_fresh( $now_utc );
	}

	/**
	 * Export safe non-sensitive summary array (omitting raw `subject_hmac`).
	 *
	 * @return array<string,int|string|null>
	 */
	public function to_safe_summary_array(): array {
		return array(
			'id'                 => $this->id,
			'blog_id'            => $this->blog_id,
			'wp_user_id'         => $this->wp_user_id,
			'identity_version'   => $this->identity_version,
			'mobile_version'     => $this->mobile_version,
			'card_version'       => $this->card_version,
			'operation'          => $this->operation,
			'provider'           => $this->provider,
			'state'              => $this->state,
			'safe_error_code'    => $this->safe_error_code,
			'http_status'        => $this->http_status,
			'provider_reference' => $this->provider_reference,
			'latency_ms'         => $this->latency_ms,
			'requested_at'       => $this->requested_at,
			'completed_at'       => $this->completed_at,
			'expires_at'         => $this->expires_at,
		);
	}
}
