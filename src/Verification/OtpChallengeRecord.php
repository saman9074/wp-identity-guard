<?php
/**
 * Immutable domain record representing a persisted row in `wpig_otp_challenges`.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use JsonSerializable;
use WPIG\Security\ValidationException;

/**
 * Safe, non-sensitive metadata view of a persisted SMS OTP challenge row in `wpig_otp_challenges` (Phase P02-B).
 *
 * Security Invariants (DS-1, DS-3, DS-4):
 * - Plaintext OTP codes are NEVER stored in `wpig_otp_challenges` or in this DTO.
 * - Raw `code_hmac`, `mobile_hmac`, and `requester_ip_hmac` digests are NOT exposed on this
 *   DTO's public properties, `__debugInfo()`, or `to_safe_summary_array()`, preventing
 *   accidental HMAC disclosure to callers, API responses, or logs.
 * - Constant-time OTP verification is performed inside `OtpChallengeRepository::verify_and_consume_or_record_failure()`
 *   against the locked database row (`SELECT ... FOR UPDATE`).
 */
final class OtpChallengeRecord implements JsonSerializable {

	/**
	 * Regex for canonical UTC datetime strings (`YYYY-MM-DD HH:MM:SS`).
	 */
	public const UTC_DATETIME_PATTERN = '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/';

	/**
	 * Primary key ID in `wpig_otp_challenges` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $id;

	/**
	 * Active site blog ID (`>= 1`).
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
	 * Profile `mobile_version` bound at challenge creation (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $mobile_version;

	/**
	 * HMAC key identifier used for `mobile_hmac`, `code_hmac`, and `requester_ip_hmac`.
	 *
	 * @var string
	 */
	public readonly string $hmac_key_id;

	/**
	 * Current challenge state (`OtpChallengePolicy::STATE_*`).
	 *
	 * @var string
	 */
	public readonly string $state;

	/**
	 * Number of failed verification attempts recorded (`0..max_attempts`).
	 *
	 * @var int
	 */
	public readonly int $attempts;

	/**
	 * Maximum allowed failed attempts before `LOCKED` (`1..10`).
	 *
	 * @var int
	 */
	public readonly int $max_attempts;

	/**
	 * Whether a `requester_ip_hmac` was recorded on this challenge row.
	 *
	 * @var bool
	 */
	public readonly bool $has_requester_ip_hmac;

	/**
	 * UTC expiration timestamp (`Y-m-d H:i:s`).
	 *
	 * @var string
	 */
	public readonly string $expires_at;

	/**
	 * Optional UTC consumption timestamp (`Y-m-d H:i:s` or `null`).
	 *
	 * @var string|null
	 */
	public readonly ?string $consumed_at;

	/**
	 * UTC creation timestamp (`Y-m-d H:i:s`).
	 *
	 * @var string
	 */
	public readonly string $created_at;

	/**
	 * Constructor.
	 *
	 * @param int         $id                    Challenge row ID (`>= 1`).
	 * @param int         $blog_id               Site blog ID (`>= 1`).
	 * @param int         $wp_user_id            WordPress user ID (`>= 1`).
	 * @param int         $mobile_version        Captured `mobile_version` (`>= 1`).
	 * @param string      $hmac_key_id           Active HMAC key ID (`1..32` chars).
	 * @param string      $state                 Challenge state (`OtpChallengePolicy::STATE_*`).
	 * @param int         $attempts              Failed attempt count (`>= 0`).
	 * @param int         $max_attempts          Maximum allowed failed attempts (`1..10`).
	 * @param bool        $has_requester_ip_hmac Whether `requester_ip_hmac` is present.
	 * @param string      $expires_at            UTC expiration timestamp (`Y-m-d H:i:s`).
	 * @param string|null $consumed_at           Optional UTC consumption timestamp (`Y-m-d H:i:s`).
	 * @param string      $created_at            UTC creation timestamp (`Y-m-d H:i:s`).
	 * @throws ValidationException If any field violates schema or domain constraints.
	 */
	public function __construct(
		int $id,
		int $blog_id,
		int $wp_user_id,
		int $mobile_version,
		string $hmac_key_id,
		string $state,
		int $attempts,
		int $max_attempts,
		bool $has_requester_ip_hmac,
		string $expires_at,
		?string $consumed_at,
		string $created_at
	) {
		if ( $id < 1 || $blog_id < 1 || $wp_user_id < 1 || $mobile_version < 1 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP challenge record IDs, blog_id, and mobile_version must be positive integers (>= 1).'
			);
		}

		$trimmed_key_id = trim( $hmac_key_id );
		if ( '' === $trimmed_key_id || strlen( $trimmed_key_id ) > 32 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP challenge hmac_key_id must be 1..32 characters.'
			);
		}

		if ( ! in_array( $state, OtpChallengePolicy::ALLOWED_STATES, true ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP challenge state is not in OtpChallengePolicy::ALLOWED_STATES.'
			);
		}

		if (
			$attempts < 0
			|| $max_attempts < OtpChallengePolicy::MIN_MAX_ATTEMPTS
			|| $max_attempts > OtpChallengePolicy::MAX_MAX_ATTEMPTS
		) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP challenge attempts or max_attempts is out of bounds.'
			);
		}

		if (
			1 !== preg_match( self::UTC_DATETIME_PATTERN, $expires_at )
			|| 1 !== preg_match( self::UTC_DATETIME_PATTERN, $created_at )
			|| ( null !== $consumed_at && 1 !== preg_match( self::UTC_DATETIME_PATTERN, $consumed_at ) )
		) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP challenge timestamps must be formatted as Y-m-d H:i:s.'
			);
		}

		$this->id                    = $id;
		$this->blog_id               = $blog_id;
		$this->wp_user_id            = $wp_user_id;
		$this->mobile_version        = $mobile_version;
		$this->hmac_key_id           = $trimmed_key_id;
		$this->state                 = $state;
		$this->attempts              = $attempts;
		$this->max_attempts          = $max_attempts;
		$this->has_requester_ip_hmac = $has_requester_ip_hmac;
		$this->expires_at            = $expires_at;
		$this->consumed_at           = $consumed_at;
		$this->created_at            = $created_at;
	}

	/**
	 * Check whether the challenge is currently in `PENDING` state.
	 */
	public function is_pending(): bool {
		return OtpChallengePolicy::STATE_PENDING === $this->state;
	}

	/**
	 * Check whether the challenge has been `CONSUMED`.
	 */
	public function is_consumed(): bool {
		return OtpChallengePolicy::STATE_CONSUMED === $this->state && null !== $this->consumed_at;
	}

	/**
	 * Check whether the challenge is in a terminal state (`CONSUMED`, `EXPIRED`, `LOCKED`, `SUPERSEDED`).
	 */
	public function is_terminal(): bool {
		return OtpChallengePolicy::STATE_PENDING !== $this->state;
	}

	/**
	 * Check whether the challenge has expired at or before `$now_utc` (`expires_at <= $now_utc`).
	 *
	 * @param string $now_utc Current UTC timestamp (`Y-m-d H:i:s`).
	 */
	public function is_expired_at( string $now_utc ): bool {
		if ( 1 !== preg_match( self::UTC_DATETIME_PATTERN, $now_utc ) ) {
			return true;
		}

		return $this->expires_at <= $now_utc;
	}

	/**
	 * Check whether this challenge is eligible for verification by `($expected_blog_id, $expected_wp_user_id, $expected_mobile_version)` at `$now_utc`.
	 *
	 * @param int    $expected_blog_id        Active site blog ID.
	 * @param int    $expected_wp_user_id     Target WordPress user ID.
	 * @param int    $expected_mobile_version Current profile `mobile_version`.
	 * @param string $now_utc                 Current UTC timestamp (`Y-m-d H:i:s`).
	 */
	public function is_eligible_for_verification(
		int $expected_blog_id,
		int $expected_wp_user_id,
		int $expected_mobile_version,
		string $now_utc
	): bool {
		return $this->blog_id === $expected_blog_id
			&& $this->wp_user_id === $expected_wp_user_id
			&& $this->mobile_version === $expected_mobile_version
			&& $this->is_pending()
			&& null === $this->consumed_at
			&& $this->attempts < $this->max_attempts
			&& ! $this->is_expired_at( $now_utc );
	}

	/**
	 * Return remaining attempts before lockout (`>= 0`).
	 */
	public function get_remaining_attempts(): int {
		return max( 0, $this->max_attempts - $this->attempts );
	}

	/**
	 * Export a safe metadata summary array (never contains OTP codes or HMAC digests).
	 *
	 * @return array<string,int|string|bool|null>
	 */
	public function to_safe_summary_array(): array {
		return array(
			'id'                    => $this->id,
			'blog_id'               => $this->blog_id,
			'wp_user_id'            => $this->wp_user_id,
			'mobile_version'        => $this->mobile_version,
			'hmac_key_id'           => $this->hmac_key_id,
			'state'                 => $this->state,
			'attempts'              => $this->attempts,
			'max_attempts'          => $this->max_attempts,
			'remaining_attempts'    => $this->get_remaining_attempts(),
			'has_requester_ip_hmac' => $this->has_requester_ip_hmac,
			'expires_at'            => $this->expires_at,
			'consumed_at'           => $this->consumed_at,
			'created_at'            => $this->created_at,
		);
	}

	/**
	 * Safe JSON serialization.
	 *
	 * @return array<string,int|string|bool|null>
	 */
	public function jsonSerialize(): array {
		return $this->to_safe_summary_array();
	}

	/**
	 * Safe debug output.
	 *
	 * @return array<string,int|string|bool|null>
	 */
	public function __debugInfo(): array {
		return $this->to_safe_summary_array();
	}
}
