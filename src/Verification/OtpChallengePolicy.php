<?php
/**
 * Domain specification, CSPRNG code generation, state machine, and rate-limit policy
 * for SMS OTP challenges (`wpig_otp_challenges`) in preparation for Phase P02-B.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use SensitiveParameter;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;
use WPIG\Storage\StorageException;

/**
 * Defines the domain rules, cryptographic challenge hashing, one-time consumption
 * transitions, attempt limits, and rate-limiting parameters for `wpig_otp_challenges` (Section 8).
 *
 * Security Invariants (DS-1, DS-3, DS-4):
 * - Generates OTP codes exclusively via CSPRNG (`random_int(0, 9)`), wrapped in `SensitiveValue`.
 * - Never persists plaintext OTP codes; computes purpose-separated `HMAC-SHA-256`
 *   (`wpig:v1:otp_challenge|<challenge_id>|<wp_user_id>|<otp_code_ascii>`) via `IdentityFingerprinter`.
 * - Verifies submitted OTP codes in constant time (`hash_equals()` inside `IdentityFingerprinter::verify_otp_challenge()`).
 * - Enforces one-time consumption (`PENDING -> CONSUMED`), short TTL expiration (`PENDING -> EXPIRED`),
 *   attempt-limit locking (`PENDING -> LOCKED` when `attempts >= max_attempts`), and superseding
 *   of prior pending challenges (`PENDING -> SUPERSEDED`) when a new challenge is issued or `mobile_version` increments.
 */
final class OtpChallengePolicy {

	/**
	 * Canonical challenge states in `wpig_otp_challenges.state` (`VARCHAR(16)`).
	 */
	public const STATE_PENDING    = 'PENDING';
	public const STATE_CONSUMED   = 'CONSUMED';
	public const STATE_EXPIRED    = 'EXPIRED';
	public const STATE_LOCKED     = 'LOCKED';
	public const STATE_SUPERSEDED = 'SUPERSEDED';

	/**
	 * Allowlisted challenge states.
	 *
	 * @var list<string>
	 */
	public const ALLOWED_STATES = array(
		self::STATE_PENDING,
		self::STATE_CONSUMED,
		self::STATE_EXPIRED,
		self::STATE_LOCKED,
		self::STATE_SUPERSEDED,
	);

	/**
	 * Default and bounded OTP code digit length (`4..10`, default `6`).
	 */
	public const DEFAULT_CODE_DIGITS = 6;
	public const MIN_CODE_DIGITS     = 4;
	public const MAX_CODE_DIGITS     = 10;

	/**
	 * Default and bounded OTP challenge lifetime in seconds (`60..300`, default `120`).
	 */
	public const DEFAULT_TTL_SECONDS = 120;
	public const MIN_TTL_SECONDS     = 60;
	public const MAX_TTL_SECONDS     = 300;

	/**
	 * Default and bounded max failed attempts before `LOCKED` (`1..10`, default `5`).
	 */
	public const DEFAULT_MAX_ATTEMPTS = 5;
	public const MIN_MAX_ATTEMPTS     = 1;
	public const MAX_MAX_ATTEMPTS     = 10;

	/**
	 * Default and bounded minimum cooldown in seconds before a user can request a new OTP (`30..300`, default `60`).
	 */
	public const DEFAULT_RESEND_COOLDOWN_SECONDS = 60;
	public const MIN_RESEND_COOLDOWN_SECONDS     = 30;
	public const MAX_RESEND_COOLDOWN_SECONDS     = 300;

	/**
	 * Allowed state transitions for an OTP challenge row in `wpig_otp_challenges`.
	 *
	 * Only a `PENDING` challenge can transition; all other states (`CONSUMED`, `EXPIRED`,
	 * `LOCKED`, `SUPERSEDED`) are terminal and immutable (one-time consumption guarantee).
	 *
	 * @var array<string,list<string>>
	 */
	private const ALLOWED_TRANSITIONS = array(
		self::STATE_PENDING    => array(
			self::STATE_CONSUMED,
			self::STATE_EXPIRED,
			self::STATE_LOCKED,
			self::STATE_SUPERSEDED,
		),
		self::STATE_CONSUMED   => array(),
		self::STATE_EXPIRED    => array(),
		self::STATE_LOCKED     => array(),
		self::STATE_SUPERSEDED => array(),
	);

	/**
	 * Generate a cryptographically secure random numeric OTP code wrapped in `SensitiveValue`.
	 *
	 * @param int $digits Number of digits (`4..10`, default `6`).
	 * @return SensitiveValue Generated ASCII digit code wrapped in `SensitiveValue`.
	 * @throws ValidationException If `$digits` is outside `[4, 10]`.
	 */
	public static function generate_code( int $digits = self::DEFAULT_CODE_DIGITS ): SensitiveValue {
		if ( $digits < self::MIN_CODE_DIGITS || $digits > self::MAX_CODE_DIGITS ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_OTP_CODE,
				sprintf(
					'OTP code length must be between %d and %d digits.',
					self::MIN_CODE_DIGITS,
					self::MAX_CODE_DIGITS
				)
			);
		}

		$buffer = '';
		try {
			for ( $i = 0; $i < $digits; $i++ ) {
				$buffer .= (string) random_int( 0, 9 );
			}
			return new SensitiveValue( $buffer );
		} finally {
			if ( '' !== $buffer && function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $buffer );
			}
		}
	}

	/**
	 * Compute the purpose-separated `code_hmac` (`wpig:v1:otp_challenge|<challenge_id>|<wp_user_id>|<code>`)
	 * using `IdentityFingerprinter`.
	 *
	 * @param IdentityFingerprinter $fingerprinter Purpose-separated HMAC fingerprinter.
	 * @param int                   $challenge_id  Primary key ID in `wpig_otp_challenges` (`>= 1`).
	 * @param int                   $wp_user_id    WordPress user ID (`>= 1`).
	 * @param SensitiveValue|string $otp_code      4..10 digit OTP code.
	 * @param string|null           $hmac_key_id   Optional explicit HMAC key ID.
	 * @return string 64-character lowercase hex HMAC-SHA-256 digest.
	 */
	public static function compute_code_hmac(
		IdentityFingerprinter $fingerprinter,
		int $challenge_id,
		int $wp_user_id,
		#[SensitiveParameter] SensitiveValue|string $otp_code,
		?string $hmac_key_id = null
	): string {
		return $fingerprinter->fingerprint_otp_challenge(
			$challenge_id,
			$wp_user_id,
			$otp_code,
			$hmac_key_id
		);
	}

	/**
	 * Verify a candidate OTP code in constant time against a stored `code_hmac` digest.
	 *
	 * @param IdentityFingerprinter $fingerprinter     Purpose-separated HMAC fingerprinter.
	 * @param string                $expected_code_hmac Stored 64-char hex `code_hmac`.
	 * @param int                   $challenge_id      Challenge row ID (`>= 1`).
	 * @param int                   $wp_user_id        WordPress user ID (`>= 1`).
	 * @param SensitiveValue|string $submitted_code    User-submitted OTP code (Persian/Arabic/ASCII digits).
	 * @param string|null           $hmac_key_id       HMAC key ID recorded on the challenge row.
	 * @return bool True if matching in constant time; false otherwise.
	 */
	public static function verify_code_constant_time(
		IdentityFingerprinter $fingerprinter,
		string $expected_code_hmac,
		int $challenge_id,
		int $wp_user_id,
		#[SensitiveParameter] SensitiveValue|string $submitted_code,
		?string $hmac_key_id = null
	): bool {
		return $fingerprinter->verify_otp_challenge(
			$expected_code_hmac,
			$challenge_id,
			$wp_user_id,
			$submitted_code,
			$hmac_key_id
		);
	}

	/**
	 * Check whether a challenge state transition (`$from_state -> $to_state`) is permitted.
	 *
	 * @param string $from_state Current challenge state.
	 * @param string $to_state   Target challenge state.
	 */
	public static function can_transition( string $from_state, string $to_state ): bool {
		if (
			! in_array( $from_state, self::ALLOWED_STATES, true )
			|| ! in_array( $to_state, self::ALLOWED_STATES, true )
		) {
			return false;
		}

		$allowed = self::ALLOWED_TRANSITIONS[ $from_state ];
		return in_array( $to_state, $allowed, true );
	}

	/**
	 * Assert that an OTP challenge can transition from `$from_state` to `$to_state`.
	 *
	 * @param string $from_state Current challenge state.
	 * @param string $to_state   Target challenge state.
	 * @throws StorageException If the transition is forbidden.
	 */
	public static function assert_can_transition( string $from_state, string $to_state ): void {
		if ( ! self::can_transition( $from_state, $to_state ) ) {
			StorageException::raise(
				StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
				sprintf( 'Disallowed OTP challenge state transition from %s to %s.', $from_state, $to_state )
			);
		}
	}

	/**
	 * Evaluate whether a new OTP challenge request is permitted under resend-cooldown,
	 * per-user/mobile hourly rate limits, and per-IP hourly rate limits.
	 *
	 * Returns `VerificationFailureCategory::NONE` if allowed, or `VerificationFailureCategory::RATE_LIMITED`
	 * if any cooldown or hourly bucket is exceeded.
	 *
	 * @param int|null $seconds_since_last_challenge Seconds elapsed since the user's most recent challenge (`null` if none).
	 * @param int      $user_attempts_last_hour      Count of challenges issued for this user/mobile in the last 3600s.
	 * @param int      $ip_attempts_last_hour        Count of challenges issued for this `requester_ip_hmac` in the last 3600s.
	 * @param int      $max_user_per_hour            Configured `rate_limit_per_user_hour` (`1..100`, default `5`).
	 * @param int      $max_ip_per_hour              Configured `rate_limit_per_ip_hour` (`1..500`, default `15`).
	 * @param int      $resend_cooldown_seconds      Required cooldown between sends (`30..300`, default `60`).
	 * @return string `VerificationFailureCategory::NONE` or `VerificationFailureCategory::RATE_LIMITED`.
	 */
	public static function evaluate_rate_limit(
		?int $seconds_since_last_challenge,
		int $user_attempts_last_hour,
		int $ip_attempts_last_hour,
		int $max_user_per_hour = 5,
		int $max_ip_per_hour = 15,
		int $resend_cooldown_seconds = self::DEFAULT_RESEND_COOLDOWN_SECONDS
	): string {
		$clamped_cooldown = max(
			self::MIN_RESEND_COOLDOWN_SECONDS,
			min( self::MAX_RESEND_COOLDOWN_SECONDS, $resend_cooldown_seconds )
		);
		$clamped_user_max = max( 1, $max_user_per_hour );
		$clamped_ip_max   = max( 1, $max_ip_per_hour );

		if ( null !== $seconds_since_last_challenge && $seconds_since_last_challenge < $clamped_cooldown ) {
			return VerificationFailureCategory::RATE_LIMITED;
		}

		if ( $user_attempts_last_hour >= $clamped_user_max || $ip_attempts_last_hour >= $clamped_ip_max ) {
			return VerificationFailureCategory::RATE_LIMITED;
		}

		return VerificationFailureCategory::NONE;
	}
}
