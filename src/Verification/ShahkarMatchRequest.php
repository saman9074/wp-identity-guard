<?php
/**
 * Immutable request DTO for Iranian Shahkar (`mobile ↔ national_code`) inquiry.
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
 * Encapsulates a normalized, version-bound Shahkar verification request.
 *
 * Security Invariants (DS-3, DS-4):
 * - Validates and normalizes `national_code` (10 digits, mod-11) and `mobile` (`09XXXXXXXXX`)
 *   before wrapping them in `SensitiveValue`.
 * - Binds the request to `(blog_id, wp_user_id, identity_version, mobile_version, correlation_id, idempotency_key)`.
 * - Redacts `__toString()` and `__debugInfo()`, and forbids PHP/JSON serialization.
 */
final class ShahkarMatchRequest implements JsonSerializable {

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
	 * Canonical 10-digit national code wrapped in `SensitiveValue`.
	 *
	 * @var SensitiveValue
	 */
	public readonly SensitiveValue $national_code;

	/**
	 * Canonical 11-digit mobile number (`09XXXXXXXXX`) wrapped in `SensitiveValue`.
	 *
	 * @var SensitiveValue
	 */
	public readonly SensitiveValue $mobile;

	/**
	 * Canonical lowercase UUID v4 request correlation ID.
	 *
	 * @var string
	 */
	public readonly string $correlation_id;

	/**
	 * 64-character lowercase hex idempotency key (`wpig_verifications.idempotency_key`).
	 *
	 * @var string
	 */
	public readonly string $idempotency_key;

	/**
	 * Whether sandbox mode is enabled.
	 *
	 * @var bool
	 */
	public readonly bool $sandbox_mode;

	/**
	 * Constructor.
	 *
	 * @param int                   $wp_user_id       WordPress user ID (`>= 1`).
	 * @param int                   $blog_id          Site blog ID (`>= 1`).
	 * @param int                   $identity_version Profile `identity_version` (`>= 1`).
	 * @param int                   $mobile_version   Profile `mobile_version` (`>= 1`).
	 * @param SensitiveValue|string $national_code    Raw or normalized 10-digit national code.
	 * @param SensitiveValue|string $mobile           Raw or normalized Iranian mobile number.
	 * @param string                $correlation_id   UUID v4 correlation identifier.
	 * @param string                $idempotency_key  64-char hex idempotency key.
	 * @param bool                  $sandbox_mode     Whether sandbox mode is enabled.
	 * @throws ValidationException If any input or identifier is invalid.
	 */
	public function __construct(
		int $wp_user_id,
		int $blog_id,
		int $identity_version,
		int $mobile_version,
		#[SensitiveParameter] SensitiveValue|string $national_code,
		#[SensitiveParameter] SensitiveValue|string $mobile,
		string $correlation_id,
		string $idempotency_key,
		bool $sandbox_mode = false
	) {
		if ( $wp_user_id < 1 || $blog_id < 1 || $identity_version < 1 || $mobile_version < 1 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Shahkar request user, blog, and version identifiers must be >= 1.'
			);
		}

		$clean_corr = strtolower( trim( $correlation_id ) );
		if ( 1 !== preg_match( AuditService::UUID_V4_PATTERN, $clean_corr ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Shahkar request correlation_id must be a canonical UUID v4.'
			);
		}

		$clean_idem = strtolower( trim( $idempotency_key ) );
		if ( 1 !== preg_match( '/^[0-9a-f]{64}$/', $clean_idem ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Shahkar request idempotency_key must be a 64-character lowercase hex digest.'
			);
		}

		$canonical_nc = IdentityNormalizer::normalize_national_code( $national_code );
		try {
			$this->national_code = new SensitiveValue( $canonical_nc );
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $canonical_nc );
			}
		}

		$canonical_mob = IdentityNormalizer::normalize_mobile( $mobile );
		try {
			$this->mobile = new SensitiveValue( $canonical_mob );
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $canonical_mob );
			}
		}

		$this->wp_user_id       = $wp_user_id;
		$this->blog_id          = $blog_id;
		$this->identity_version = $identity_version;
		$this->mobile_version   = $mobile_version;
		$this->correlation_id   = $clean_corr;
		$this->idempotency_key  = $clean_idem;
		$this->sandbox_mode     = $sandbox_mode;
	}

	/**
	 * Wipe sensitive national code and mobile buffers from memory after provider call.
	 */
	public function wipe(): void {
		$this->national_code->wipe();
		$this->mobile->wipe();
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
			'wp_user_id'       => $this->wp_user_id,
			'blog_id'          => $this->blog_id,
			'identity_version' => $this->identity_version,
			'mobile_version'   => $this->mobile_version,
			'national_code'    => SensitiveValue::REDACTED,
			'mobile'           => SensitiveValue::REDACTED,
			'correlation_id'   => $this->correlation_id,
			'idempotency_key'  => $this->idempotency_key,
			'sandbox_mode'     => $this->sandbox_mode,
		);
	}

	/**
	 * Forbid PHP serialization.
	 *
	 * @throws ValidationException Always thrown.
	 */
	public function __serialize(): array {
		ValidationException::raise(
			ValidationException::CODE_INVALID_AUDIT_METADATA,
			'Serialization of ShahkarMatchRequest is prohibited.'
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
			ValidationException::CODE_INVALID_AUDIT_METADATA,
			'Unserialization of ShahkarMatchRequest is prohibited.'
		);
	}

	/**
	 * Forbid JSON serialization.
	 *
	 * @throws ValidationException Always thrown.
	 */
	public function jsonSerialize(): mixed {
		ValidationException::raise(
			ValidationException::CODE_INVALID_AUDIT_METADATA,
			'JSON serialization of ShahkarMatchRequest is prohibited.'
		);
	}
}
