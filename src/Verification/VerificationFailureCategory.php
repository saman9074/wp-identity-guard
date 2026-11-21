<?php
/**
 * Normalized internal verification failure categories and retry/state classification.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use WPIG\Security\ValidationException;
use WPIG\Storage\ProfileRecord;

/**
 * Classifies verification and provider failures into safe, non-sensitive internal error codes
 * compatible with `wpig_verifications.safe_error_code` (`VARCHAR(64)`) and `AuditService`.
 *
 * Security Invariants (DS-4, ADR-004):
 * - Raw provider error strings, stack traces, and HTTP payloads are never exposed or stored.
 * - Every failure maps deterministically to a non-VERIFIED target verification state.
 * - Malformed or ambiguous provider responses map to `PROVIDER_MALFORMED_RESPONSE` (`UNAVAILABLE`),
 *   never to `VERIFIED`.
 */
final class VerificationFailureCategory {

	/**
	 * No error (used only when an operation is `PENDING` or `VERIFIED`).
	 */
	public const NONE = 'NONE';

	/**
	 * Authoritative negative match from Shahkar (`mobile` does not belong to `national_code`).
	 */
	public const IDENTITY_MISMATCH = 'IDENTITY_MISMATCH';

	/**
	 * Local or provider input validation rejection (malformed national code, mobile, etc.).
	 */
	public const INVALID_INPUT = 'INVALID_INPUT';

	/**
	 * Submitted OTP code did not match the challenge HMAC.
	 */
	public const OTP_INVALID_CODE = 'OTP_INVALID_CODE';

	/**
	 * OTP challenge TTL expired before consumption.
	 */
	public const OTP_EXPIRED = 'OTP_EXPIRED';

	/**
	 * OTP challenge reached `max_attempts` and was locked.
	 */
	public const OTP_MAX_ATTEMPTS_EXCEEDED = 'OTP_MAX_ATTEMPTS_EXCEEDED';

	/**
	 * Local or provider rate limit / cooldown exceeded (HTTP 429 or local bucket).
	 */
	public const RATE_LIMITED = 'RATE_LIMITED';

	/**
	 * Outbound HTTP transport or read timeout.
	 */
	public const PROVIDER_TIMEOUT = 'PROVIDER_TIMEOUT';

	/**
	 * Provider HTTP 5xx, maintenance mode, or upstream registry unavailability.
	 */
	public const PROVIDER_UNAVAILABLE = 'PROVIDER_UNAVAILABLE';

	/**
	 * Provider authentication/authorization failure (HTTP 401/403 or invalid merchant key).
	 */
	public const PROVIDER_AUTH_FAILED = 'PROVIDER_AUTH_FAILED';

	/**
	 * Provider quota/credit exhaustion or local daily request budget exceeded.
	 */
	public const PROVIDER_QUOTA_EXCEEDED = 'PROVIDER_QUOTA_EXCEEDED';

	/**
	 * Provider returned HTTP 2xx/error with missing, unparseable, or contradictory schema fields.
	 */
	public const PROVIDER_MALFORMED_RESPONSE = 'PROVIDER_MALFORMED_RESPONSE';

	/**
	 * National code is already bound (`D14`) to another WordPress user on the current site.
	 */
	public const IDENTITY_CONFLICT = 'IDENTITY_CONFLICT';

	/**
	 * Profile `identity_version` or `mobile_version` changed while the attempt was in flight.
	 */
	public const VERSION_SUPERSEDED = 'VERSION_SUPERSEDED';

	/**
	 * Allowlisted failure category codes.
	 *
	 * @var list<string>
	 */
	public const ALLOWED_CATEGORIES = array(
		self::NONE,
		self::IDENTITY_MISMATCH,
		self::INVALID_INPUT,
		self::OTP_INVALID_CODE,
		self::OTP_EXPIRED,
		self::OTP_MAX_ATTEMPTS_EXCEEDED,
		self::RATE_LIMITED,
		self::PROVIDER_TIMEOUT,
		self::PROVIDER_UNAVAILABLE,
		self::PROVIDER_AUTH_FAILED,
		self::PROVIDER_QUOTA_EXCEEDED,
		self::PROVIDER_MALFORMED_RESPONSE,
		self::IDENTITY_CONFLICT,
		self::VERSION_SUPERSEDED,
	);

	/**
	 * Check whether a failure category code is valid.
	 *
	 * @param string $category Candidate category code.
	 */
	public static function is_valid( string $category ): bool {
		return in_array( $category, self::ALLOWED_CATEGORIES, true );
	}

	/**
	 * Assert that a failure category code is valid.
	 *
	 * @param string $category Candidate category code.
	 * @throws ValidationException If the category is not in `ALLOWED_CATEGORIES`.
	 */
	public static function assert_valid( string $category ): void {
		if ( ! self::is_valid( $category ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Unsupported or unrecognized verification failure category.'
			);
		}
	}

	/**
	 * Determine whether an attempt with this failure category is safely retryable
	 * without modifying the user's underlying identity attributes or merchant credentials.
	 *
	 * @param string $category Validated failure category.
	 */
	public static function is_retryable( string $category ): bool {
		self::assert_valid( $category );

		return in_array(
			$category,
			array(
				self::RATE_LIMITED,
				self::PROVIDER_TIMEOUT,
				self::PROVIDER_UNAVAILABLE,
			),
			true
		);
	}

	/**
	 * Map a non-NONE failure category to its target `wpig_verifications.state` value.
	 *
	 * Security Invariant: No failure category can ever map to `ProfileRecord::STATE_VERIFIED`.
	 *
	 * @param string $category Validated failure category (must not be `NONE`).
	 * @return string Target verification state constant from `ProfileRecord::STATE_*`.
	 * @throws ValidationException If `$category` is `NONE` or invalid.
	 */
	public static function to_verification_state( string $category ): string {
		self::assert_valid( $category );

		switch ( $category ) {
			case self::IDENTITY_MISMATCH:
			case self::OTP_INVALID_CODE:
			case self::OTP_MAX_ATTEMPTS_EXCEEDED:
				return ProfileRecord::STATE_REJECTED;

			case self::INVALID_INPUT:
				return ProfileRecord::STATE_INVALID_INPUT;

			case self::OTP_EXPIRED:
			case self::VERSION_SUPERSEDED:
				return ProfileRecord::STATE_EXPIRED;

			case self::IDENTITY_CONFLICT:
				return ProfileRecord::STATE_REVIEW_REQUIRED;

			case self::RATE_LIMITED:
			case self::PROVIDER_TIMEOUT:
			case self::PROVIDER_UNAVAILABLE:
			case self::PROVIDER_AUTH_FAILED:
			case self::PROVIDER_QUOTA_EXCEEDED:
			case self::PROVIDER_MALFORMED_RESPONSE:
				return ProfileRecord::STATE_UNAVAILABLE;

			default:
				ValidationException::raise(
					ValidationException::CODE_INVALID_AUDIT_METADATA,
					'Failure category NONE cannot be mapped to a failure verification state.'
				);
		}
	}
}
