<?php
/**
 * Canonical verification operation identifiers reconciled with `wpig_verifications.operation`.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use WPIG\Security\ValidationException;

/**
 * Defines and validates canonical verification operation types stored in
 * `{$wpdb->prefix}wpig_verifications.operation` (`VARCHAR(32)`).
 */
final class VerificationOperation {

	/**
	 * Outbound SMS OTP challenge dispatch (`wpig_otp_challenges` + `wpig_verifications`).
	 */
	public const OTP_SEND = 'otp_send';

	/**
	 * SMS OTP challenge code verification proving mobile number possession.
	 */
	public const OTP_VERIFY = 'otp_verify';

	/**
	 * Iranian Shahkar inquiry proving `mobile ↔ national_code` ownership match.
	 */
	public const SHAHKAR = 'shahkar';

	/**
	 * Bank card ownership match (`card ↔ national_code + birth_date`) under C1 model (reserved for P03).
	 */
	public const CARD_MATCH = 'card_match';

	/**
	 * Allowlisted verification operation identifiers.
	 *
	 * @var list<string>
	 */
	public const ALLOWED_OPERATIONS = array(
		self::OTP_SEND,
		self::OTP_VERIFY,
		self::SHAHKAR,
		self::CARD_MATCH,
	);

	/**
	 * Return all supported verification operations.
	 *
	 * @return list<string>
	 */
	public static function all(): array {
		return self::ALLOWED_OPERATIONS;
	}

	/**
	 * Check whether an operation identifier is valid.
	 *
	 * @param string $operation Candidate operation slug.
	 */
	public static function is_valid( string $operation ): bool {
		return in_array( $operation, self::ALLOWED_OPERATIONS, true );
	}

	/**
	 * Assert that an operation identifier is valid, failing closed with `ValidationException`.
	 *
	 * @param string $operation Candidate operation slug.
	 * @throws ValidationException If the operation is unsupported.
	 */
	public static function assert_valid( string $operation ): void {
		if ( ! self::is_valid( $operation ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Unsupported or unrecognized verification operation.'
			);
		}
	}

	/**
	 * Whether the operation requires a 64-char hex `subject_hmac` in `wpig_verifications`.
	 *
	 * - `shahkar`: requires `national_code_hmac` (`wpig:v1:national_code`).
	 * - `otp_send` / `otp_verify`: requires `mobile_hmac` (`wpig:v1:mobile`).
	 * - `card_match`: `subject_hmac` is optional/null under C1 (no card PAN HMAC stored).
	 *
	 * @param string $operation Validated operation slug.
	 */
	public static function requires_subject_hmac( string $operation ): bool {
		return in_array(
			$operation,
			array(
				self::OTP_SEND,
				self::OTP_VERIFY,
				self::SHAHKAR,
			),
			true
		);
	}
}
