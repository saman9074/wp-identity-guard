<?php
/**
 * Immutable request DTO for SMS OTP challenge delivery (`OtpDeliveryProviderInterface`).
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use JsonSerializable;
use SensitiveParameter;
use WPIG\Audit\AuditService;
use WPIG\Security\IdentityNormalizer;
use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;

/**
 * Encapsulates a normalized, validated SMS OTP delivery request for a specific
 * `wpig_otp_challenges` challenge row.
 *
 * Security Invariants (DS-4):
 * - Normalizes the recipient mobile number to canonical `09XXXXXXXXX` and validates
 *   the numeric OTP code (`4..10` ASCII digits) before wrapping both in `SensitiveValue`.
 * - Redacts `__toString()` and `__debugInfo()`, and forbids PHP/JSON serialization.
 */
final class OtpDeliveryRequest implements JsonSerializable {

	/**
	 * Challenge row ID in `wpig_otp_challenges` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $challenge_id;

	/**
	 * Target WordPress user ID (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $wp_user_id;

	/**
	 * Active site blog ID (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $blog_id;

	/**
	 * Captured `mobile_version` (`>= 1`).
	 *
	 * @var int
	 */
	public readonly int $mobile_version;

	/**
	 * Canonical normalized mobile number (`09XXXXXXXXX`) wrapped in `SensitiveValue`.
	 *
	 * @var SensitiveValue
	 */
	public readonly SensitiveValue $mobile;

	/**
	 * Generated numeric OTP challenge code wrapped in `SensitiveValue`.
	 *
	 * @var SensitiveValue
	 */
	public readonly SensitiveValue $otp_code;

	/**
	 * Canonical lowercase UUID v4 request correlation ID.
	 *
	 * @var string
	 */
	public readonly string $correlation_id;

	/**
	 * Challenge lifetime in seconds (`60..300`).
	 *
	 * @var int
	 */
	public readonly int $expires_in_seconds;

	/**
	 * Whether sandbox/test delivery mode is active.
	 *
	 * @var bool
	 */
	public readonly bool $sandbox_mode;

	/**
	 * Constructor.
	 *
	 * @param int                   $challenge_id       Row ID in `wpig_otp_challenges` (`>= 1`).
	 * @param int                   $wp_user_id         WordPress user ID (`>= 1`).
	 * @param int                   $blog_id            Site blog ID (`>= 1`).
	 * @param int                   $mobile_version     Profile `mobile_version` (`>= 1`).
	 * @param SensitiveValue|string $mobile             Raw or normalized Iranian mobile number.
	 * @param SensitiveValue|string $otp_code           Generated 4..10 digit OTP code.
	 * @param string                $correlation_id     UUID v4 correlation identifier.
	 * @param int                   $expires_in_seconds Challenge TTL in seconds (`60..300`).
	 * @param bool                  $sandbox_mode       Whether sandbox mode is enabled.
	 * @throws ValidationException If any parameter is invalid.
	 */
	public function __construct(
		int $challenge_id,
		int $wp_user_id,
		int $blog_id,
		int $mobile_version,
		#[SensitiveParameter] SensitiveValue|string $mobile,
		#[SensitiveParameter] SensitiveValue|string $otp_code,
		string $correlation_id,
		int $expires_in_seconds = 120,
		bool $sandbox_mode = false
	) {
		if ( $challenge_id < 1 || $wp_user_id < 1 || $blog_id < 1 || $mobile_version < 1 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP delivery request identifiers and version counters must be >= 1.'
			);
		}

		if ( $expires_in_seconds < 60 || $expires_in_seconds > 300 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP delivery expires_in_seconds must be between 60 and 300 seconds.'
			);
		}

		$normalized_corr = strtolower( trim( $correlation_id ) );
		if ( 1 !== preg_match( AuditService::UUID_V4_PATTERN, $normalized_corr ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'OTP delivery correlation_id must be a canonical UUID v4.'
			);
		}

		$canonical_mobile = IdentityNormalizer::normalize_mobile( $mobile );
		try {
			$this->mobile = new SensitiveValue( $canonical_mobile );
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $canonical_mobile );
			}
		}

		$raw_code   = $otp_code instanceof SensitiveValue ? $otp_code->reveal() : $otp_code;
		$ascii_code = IdentityNormalizer::digits_to_ascii( trim( $raw_code ) );
		if ( 1 !== preg_match( '/^\d{4,10}$/', $ascii_code ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_OTP_CODE,
				'OTP delivery code must consist of 4 to 10 ASCII digits.'
			);
		}

		try {
			$this->otp_code = new SensitiveValue( $ascii_code );
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $ascii_code );
			}
		}

		$this->challenge_id       = $challenge_id;
		$this->wp_user_id         = $wp_user_id;
		$this->blog_id            = $blog_id;
		$this->mobile_version     = $mobile_version;
		$this->correlation_id     = $normalized_corr;
		$this->expires_in_seconds = $expires_in_seconds;
		$this->sandbox_mode       = $sandbox_mode;
	}

	/**
	 * Wipe sensitive mobile and OTP buffers from memory after provider dispatch.
	 */
	public function wipe(): void {
		$this->mobile->wipe();
		$this->otp_code->wipe();
	}

	/**
	 * Redact accidental string conversion.
	 */
	public function __toString(): string {
		return SensitiveValue::REDACTED;
	}

	/**
	 * Redact debug dump output.
	 *
	 * @return array<string,int|string|bool>
	 */
	public function __debugInfo(): array {
		return array(
			'challenge_id'       => $this->challenge_id,
			'wp_user_id'         => $this->wp_user_id,
			'blog_id'            => $this->blog_id,
			'mobile_version'     => $this->mobile_version,
			'mobile'             => SensitiveValue::REDACTED,
			'otp_code'           => SensitiveValue::REDACTED,
			'correlation_id'     => $this->correlation_id,
			'expires_in_seconds' => $this->expires_in_seconds,
			'sandbox_mode'       => $this->sandbox_mode,
		);
	}

	/**
	 * Forbid PHP serialization.
	 *
	 * @throws ValidationException Always thrown.
	 */
	public function __serialize(): array {
		ValidationException::raise(
			ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
			'Serialization of OtpDeliveryRequest is prohibited.'
		);
	}

	/**
	 * Forbid PHP unserialization.
	 *
	 * @param array<string,mixed> $data Serialized payload.
	 * @throws ValidationException Always thrown.
	 */
	public function __unserialize( array $data ): void {
		unset( $data );
		ValidationException::raise(
			ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
			'Unserialization of OtpDeliveryRequest is prohibited.'
		);
	}

	/**
	 * Forbid JSON serialization.
	 *
	 * @throws ValidationException Always thrown.
	 */
	public function jsonSerialize(): mixed {
		ValidationException::raise(
			ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
			'JSON serialization of OtpDeliveryRequest is prohibited.'
		);
	}
}
