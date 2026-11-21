<?php
/**
 * Immutable provider-neutral result DTO for SMS OTP delivery (`OtpDeliveryProviderInterface`).
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use WPIG\Audit\AuditService;
use WPIG\Security\ValidationException;

/**
 * Represents the normalized outcome of an SMS OTP challenge dispatch attempt.
 *
 * Security Invariants (Section 4):
 * - An SMS OTP provider only transports the challenge code to the recipient mobile;
 *   it is NEVER trusted to determine mobile possession or identity ownership.
 * - `can_authorize_identity_binding()` always returns `false`.
 * - Never stores or exposes raw provider HTTP bodies or sensitive metadata.
 */
final class OtpDeliveryResult {

	public const STATUS_DELIVERED = 'DELIVERED';
	public const STATUS_FAILED    = 'FAILED';

	/**
	 * Validated provider slug (`[a-z0-9_]{2,32}`).
	 *
	 * @var string
	 */
	public readonly string $provider_slug;

	/**
	 * Canonical lowercase UUID v4 correlation ID.
	 *
	 * @var string
	 */
	public readonly string $correlation_id;

	/**
	 * Delivery status (`DELIVERED` or `FAILED`).
	 *
	 * @var string
	 */
	public readonly string $delivery_status;

	/**
	 * Normalized failure category (`VerificationFailureCategory::*`).
	 *
	 * @var string
	 */
	public readonly string $failure_category;

	/**
	 * Whether the failed delivery is safely retryable after cooldown.
	 *
	 * @var bool
	 */
	public readonly bool $retryable;

	/**
	 * Optional HTTP status code (`100..599`).
	 *
	 * @var int|null
	 */
	public readonly ?int $http_status;

	/**
	 * Optional sanitized opaque provider tracking reference (`[A-Za-z0-9._:-]{1,128}`).
	 *
	 * @var string|null
	 */
	public readonly ?string $provider_reference;

	/**
	 * Optional request latency in milliseconds (`>= 0`).
	 *
	 * @var int|null
	 */
	public readonly ?int $latency_ms;

	/**
	 * Private constructor; use `delivered()` or `failed()` factories.
	 *
	 * @param string      $provider_slug      Provider slug.
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param string      $delivery_status    `DELIVERED` or `FAILED`.
	 * @param string      $failure_category   Failure category constant.
	 * @param bool        $retryable          Whether retryable.
	 * @param int|null    $http_status        Optional HTTP status code.
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 */
	private function __construct(
		string $provider_slug,
		string $correlation_id,
		string $delivery_status,
		string $failure_category,
		bool $retryable,
		?int $http_status,
		?string $provider_reference,
		?int $latency_ms
	) {
		$this->provider_slug      = $provider_slug;
		$this->correlation_id     = $correlation_id;
		$this->delivery_status    = $delivery_status;
		$this->failure_category   = $failure_category;
		$this->retryable          = $retryable;
		$this->http_status        = $http_status;
		$this->provider_reference = $provider_reference;
		$this->latency_ms         = $latency_ms;
	}

	/**
	 * Create a verified `DELIVERED` SMS dispatch result.
	 *
	 * @param string      $provider_slug      Provider identifier (`[a-z0-9_]{2,32}`).
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param int         $http_status        HTTP 2xx status code (`200..299`).
	 * @param string|null $provider_reference Optional opaque provider message reference.
	 * @param int|null    $latency_ms         Optional latency in ms.
	 * @return self
	 * @throws ValidationException If any parameter is invalid or non-2xx.
	 */
	public static function delivered(
		string $provider_slug,
		string $correlation_id,
		int $http_status = 200,
		?string $provider_reference = null,
		?int $latency_ms = null
	): self {
		$clean_provider = self::validate_provider_slug( $provider_slug );
		$clean_corr     = self::validate_correlation_id( $correlation_id );
		$clean_ref      = self::sanitize_provider_reference( $provider_reference );
		$clean_latency  = self::validate_latency( $latency_ms );

		if ( $http_status < 200 || $http_status > 299 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'OTP delivered result requires a 2xx HTTP status code.'
			);
		}

		return new self(
			$clean_provider,
			$clean_corr,
			self::STATUS_DELIVERED,
			VerificationFailureCategory::NONE,
			false,
			$http_status,
			$clean_ref,
			$clean_latency
		);
	}

	/**
	 * Create a normalized `FAILED` SMS dispatch result.
	 *
	 * @param string      $provider_slug      Provider identifier (`[a-z0-9_]{2,32}`).
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param string      $failure_category   Non-NONE `VerificationFailureCategory::*` constant.
	 * @param int|null    $http_status        Optional HTTP status code (`100..599`).
	 * @param string|null $provider_reference Optional opaque provider reference.
	 * @param int|null    $latency_ms         Optional latency in ms.
	 * @return self
	 * @throws ValidationException If `$failure_category` is `NONE` or invalid.
	 */
	public static function failed(
		string $provider_slug,
		string $correlation_id,
		string $failure_category,
		?int $http_status = null,
		?string $provider_reference = null,
		?int $latency_ms = null
	): self {
		$clean_provider = self::validate_provider_slug( $provider_slug );
		$clean_corr     = self::validate_correlation_id( $correlation_id );
		$clean_ref      = self::sanitize_provider_reference( $provider_reference );
		$clean_latency  = self::validate_latency( $latency_ms );
		$clean_http     = self::validate_http_status( $http_status );

		VerificationFailureCategory::assert_valid( $failure_category );
		if ( VerificationFailureCategory::NONE === $failure_category ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Failed OTP delivery result must specify a non-NONE failure category.'
			);
		}

		return new self(
			$clean_provider,
			$clean_corr,
			self::STATUS_FAILED,
			$failure_category,
			VerificationFailureCategory::is_retryable( $failure_category ),
			$clean_http,
			$clean_ref,
			$clean_latency
		);
	}

	/**
	 * Whether the SMS challenge was accepted for delivery by the provider.
	 */
	public function is_delivered(): bool {
		return self::STATUS_DELIVERED === $this->delivery_status
			&& VerificationFailureCategory::NONE === $this->failure_category;
	}

	/**
	 * SMS OTP delivery NEVER proves identity ownership or authorizes binding (`Section 4`).
	 */
	public function can_authorize_identity_binding(): bool {
		return false;
	}

	/**
	 * Validate provider slug (`[a-z0-9_]{2,32}`).
	 *
	 * @param string $provider_slug Raw provider slug.
	 * @throws ValidationException If invalid.
	 */
	private static function validate_provider_slug( string $provider_slug ): string {
		$clean = strtolower( trim( $provider_slug ) );
		if ( 1 !== preg_match( '/^[a-z0-9_]{2,32}$/', $clean ) || 'none' === $clean ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Provider slug must match [a-z0-9_]{2,32} and cannot be "none".'
			);
		}
		return $clean;
	}

	/**
	 * Validate UUID v4 correlation ID.
	 *
	 * @param string $correlation_id Raw correlation ID.
	 * @throws ValidationException If invalid.
	 */
	private static function validate_correlation_id( string $correlation_id ): string {
		$clean = strtolower( trim( $correlation_id ) );
		if ( 1 !== preg_match( AuditService::UUID_V4_PATTERN, $clean ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Correlation ID must be a canonical lowercase UUID v4.'
			);
		}
		return $clean;
	}

	/**
	 * Validate and sanitize optional provider reference, rejecting any sensitive PII/token pattern.
	 *
	 * @param string|null $provider_reference Raw provider reference.
	 * @throws ValidationException If malformed or contains sensitive patterns.
	 */
	private static function sanitize_provider_reference( ?string $provider_reference ): ?string {
		if ( null === $provider_reference ) {
			return null;
		}
		$trimmed = trim( $provider_reference );
		if ( '' === $trimmed ) {
			return null;
		}
		if ( 1 !== preg_match( '/^[A-Za-z0-9._:-]{1,128}$/', $trimmed ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Provider reference must match [A-Za-z0-9._:-]{1,128} and must not contain raw payloads.'
			);
		}
		AuditService::assert_no_sensitive_string( $trimmed );
		return $trimmed;
	}

	/**
	 * Validate optional HTTP status (`100..599`).
	 *
	 * @param int|null $http_status Raw HTTP status.
	 * @throws ValidationException If out of range.
	 */
	private static function validate_http_status( ?int $http_status ): ?int {
		if ( null === $http_status ) {
			return null;
		}
		if ( $http_status < 100 || $http_status > 599 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'HTTP status code must be between 100 and 599.'
			);
		}
		return $http_status;
	}

	/**
	 * Validate optional latency (`>= 0`).
	 *
	 * @param int|null $latency_ms Raw latency in ms.
	 * @throws ValidationException If negative.
	 */
	private static function validate_latency( ?int $latency_ms ): ?int {
		if ( null === $latency_ms ) {
			return null;
		}
		if ( $latency_ms < 0 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Latency in milliseconds cannot be negative.'
			);
		}
		return $latency_ms;
	}
}
