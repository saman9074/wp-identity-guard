<?php
/**
 * Immutable provider-neutral result DTO for Iranian Shahkar (`mobile ↔ national_code`) inquiry.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use WPIG\Audit\AuditService;
use WPIG\Security\ValidationException;

/**
 * Represents the validated, provider-neutral outcome of a Shahkar ownership inquiry.
 *
 * Security Invariants (Sections 3 & 4):
 * - Explicitly distinguishes three domain outcomes:
 *   1. `OUTCOME_MATCHED`: Authoritative positive confirmation (`target_state = 'VERIFIED'`).
 *   2. `OUTCOME_MISMATCHED`: Authoritative negative response (`target_state = 'REJECTED'`).
 *   3. `OUTCOME_INDETERMINATE`: Transport, timeout, rate-limit, auth, quota, or malformed
 *      response (`target_state = 'UNAVAILABLE'` or `'INVALID_INPUT'`).
 * - A transport HTTP 200 success is NOT automatically a verification success:
 *   `from_normalized_provider_response()` fails closed to `OUTCOME_INDETERMINATE`
 *   (`PROVIDER_MALFORMED_RESPONSE`) if the parsed boolean match indicator is missing or non-boolean.
 * - Never exposes or stores raw provider JSON payloads or sensitive strings.
 */
final class ShahkarMatchResult {

	public const OUTCOME_MATCHED       = 'MATCHED';
	public const OUTCOME_MISMATCHED    = 'MISMATCHED';
	public const OUTCOME_INDETERMINATE = 'INDETERMINATE';

	/**
	 * Validated provider slug (`[a-z0-9_]{2,32}`).
	 *
	 * @var string
	 */
	public readonly string $provider_slug;

	/**
	 * Canonical lowercase UUID v4 request correlation ID.
	 *
	 * @var string
	 */
	public readonly string $correlation_id;

	/**
	 * Domain outcome (`MATCHED`, `MISMATCHED`, or `INDETERMINATE`).
	 *
	 * @var string
	 */
	public readonly string $outcome;

	/**
	 * Target `wpig_verifications.state` (`VERIFIED`, `REJECTED`, `UNAVAILABLE`, or `INVALID_INPUT`).
	 *
	 * @var string
	 */
	public readonly string $target_state;

	/**
	 * Normalized failure category (`VerificationFailureCategory::*`).
	 *
	 * @var string
	 */
	public readonly string $failure_category;

	/**
	 * Whether the attempt is safely retryable.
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
	 * Optional sanitized opaque provider reference (`[A-Za-z0-9._:-]{1,128}`).
	 *
	 * @var string|null
	 */
	public readonly ?string $provider_reference;

	/**
	 * Optional request duration in milliseconds (`>= 0`).
	 *
	 * @var int|null
	 */
	public readonly ?int $latency_ms;

	/**
	 * Private constructor; instantiate via `matched()`, `mismatched()`, `indeterminate()`,
	 * or `from_normalized_provider_response()`.
	 *
	 * @param string      $provider_slug      Provider slug.
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param string      $outcome            `MATCHED`, `MISMATCHED`, or `INDETERMINATE`.
	 * @param string      $target_state       Target `wpig_verifications.state`.
	 * @param string      $failure_category   Failure category constant.
	 * @param bool        $retryable          Whether safely retryable.
	 * @param int|null    $http_status        Optional HTTP status code.
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 */
	private function __construct(
		string $provider_slug,
		string $correlation_id,
		string $outcome,
		string $target_state,
		string $failure_category,
		bool $retryable,
		?int $http_status,
		?string $provider_reference,
		?int $latency_ms
	) {
		$this->provider_slug      = $provider_slug;
		$this->correlation_id     = $correlation_id;
		$this->outcome            = $outcome;
		$this->target_state       = $target_state;
		$this->failure_category   = $failure_category;
		$this->retryable          = $retryable;
		$this->http_status        = $http_status;
		$this->provider_reference = $provider_reference;
		$this->latency_ms         = $latency_ms;
	}

	/**
	 * Construct an authoritative `MATCHED` (`VERIFIED`) Shahkar result.
	 *
	 * Requires a 2xx HTTP status (`200..299`).
	 *
	 * @param string      $provider_slug      Provider identifier (`[a-z0-9_]{2,32}`).
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param int         $http_status        HTTP 2xx status code (`200..299`).
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 * @return self
	 * @throws ValidationException If HTTP status is not 2xx or metadata is invalid.
	 */
	public static function matched(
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
				'Authoritative Shahkar MATCHED outcome requires a 2xx HTTP status code.'
			);
		}

		return new self(
			$clean_provider,
			$clean_corr,
			self::OUTCOME_MATCHED,
			VerificationStateMachine::STATE_VERIFIED,
			VerificationFailureCategory::NONE,
			false,
			$http_status,
			$clean_ref,
			$clean_latency
		);
	}

	/**
	 * Construct an authoritative `MISMATCHED` (`REJECTED`) Shahkar result.
	 *
	 * @param string      $provider_slug      Provider identifier (`[a-z0-9_]{2,32}`).
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param int|null    $http_status        Optional HTTP status code (`100..599`).
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 * @return self
	 * @throws ValidationException If parameters are invalid.
	 */
	public static function mismatched(
		string $provider_slug,
		string $correlation_id,
		?int $http_status = 200,
		?string $provider_reference = null,
		?int $latency_ms = null
	): self {
		$clean_provider = self::validate_provider_slug( $provider_slug );
		$clean_corr     = self::validate_correlation_id( $correlation_id );
		$clean_ref      = self::sanitize_provider_reference( $provider_reference );
		$clean_latency  = self::validate_latency( $latency_ms );
		$clean_http     = self::validate_http_status( $http_status );

		return new self(
			$clean_provider,
			$clean_corr,
			self::OUTCOME_MISMATCHED,
			VerificationStateMachine::STATE_REJECTED,
			VerificationFailureCategory::IDENTITY_MISMATCH,
			false,
			$clean_http,
			$clean_ref,
			$clean_latency
		);
	}

	/**
	 * Construct a fail-closed `INDETERMINATE` result for transport, auth, rate-limit,
	 * input validation, or malformed-response failures.
	 *
	 * @param string      $provider_slug      Provider identifier (`[a-z0-9_]{2,32}`).
	 * @param string      $correlation_id     UUID v4 correlation ID.
	 * @param string      $failure_category   Non-NONE failure category.
	 * @param int|null    $http_status        Optional HTTP status code (`100..599`).
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 * @return self
	 * @throws ValidationException If `$failure_category` is `NONE`, `IDENTITY_MISMATCH`, or invalid.
	 */
	public static function indeterminate(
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
		if (
			VerificationFailureCategory::NONE === $failure_category
			|| VerificationFailureCategory::IDENTITY_MISMATCH === $failure_category
		) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Indeterminate Shahkar result cannot use NONE or IDENTITY_MISMATCH failure category.'
			);
		}

		$target_state = VerificationFailureCategory::to_verification_state( $failure_category );

		return new self(
			$clean_provider,
			$clean_corr,
			self::OUTCOME_INDETERMINATE,
			$target_state,
			$failure_category,
			VerificationFailureCategory::is_retryable( $failure_category ),
			$clean_http,
			$clean_ref,
			$clean_latency
		);
	}

	/**
	 * Safely evaluate a provider adapter's parsed response fields into a `ShahkarMatchResult`.
	 *
	 * Fail-Closed Rules (Sections 3 & 4):
	 * - Transport HTTP 200 alone NEVER produces `MATCHED`: `$parsed_match_flag` MUST be
	 *   strictly boolean `true` or `false` with `$explicit_failure_category === null`.
	 * - Any non-2xx HTTP status, non-boolean `$parsed_match_flag` (e.g. `null`, `'true'`, `1`, `array`),
	 *   or invalid provider reference fails closed to `OUTCOME_INDETERMINATE` (never `VERIFIED`).
	 *
	 * @param string      $provider_slug             Provider identifier (`[a-z0-9_]{2,32}`).
	 * @param string      $correlation_id            UUID v4 correlation ID.
	 * @param int|null    $http_status               HTTP status code received (`100..599` or `null` on timeout).
	 * @param mixed       $parsed_match_flag         Adapter-extracted match boolean (`true`, `false`, or `null`/invalid).
	 * @param string|null $explicit_failure_category Optional adapter-classified failure category.
	 * @param string|null $provider_reference        Optional candidate provider tracking reference.
	 * @param int|null    $latency_ms                Optional request duration in milliseconds.
	 * @return self
	 * @throws ValidationException If `$provider_slug` or `$correlation_id` is invalid.
	 */
	public static function from_normalized_provider_response(
		string $provider_slug,
		string $correlation_id,
		?int $http_status,
		mixed $parsed_match_flag,
		?string $explicit_failure_category = null,
		?string $provider_reference = null,
		?int $latency_ms = null
	): self {
		// Sanitize provider_reference fail-closed: if it contains unsafe characters or PII patterns, drop it and mark malformed.
		$safe_ref      = null;
		$ref_malformed = false;
		if ( null !== $provider_reference && '' !== trim( $provider_reference ) ) {
			try {
				$safe_ref = self::sanitize_provider_reference( $provider_reference );
			} catch ( ValidationException ) {
				$safe_ref      = null;
				$ref_malformed = true;
			}
		}

		$safe_http = ( null !== $http_status && $http_status >= 100 && $http_status <= 599 )
			? $http_status
			: null;

		if ( $ref_malformed ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$safe_http,
				null,
				$latency_ms
			);
		}

		if ( null !== $explicit_failure_category && VerificationFailureCategory::NONE !== $explicit_failure_category ) {
			if ( VerificationFailureCategory::IDENTITY_MISMATCH === $explicit_failure_category ) {
				return self::mismatched( $provider_slug, $correlation_id, $safe_http, $safe_ref, $latency_ms );
			}
			$category = VerificationFailureCategory::is_valid( $explicit_failure_category )
				? $explicit_failure_category
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;

			return self::indeterminate( $provider_slug, $correlation_id, $category, $safe_http, $safe_ref, $latency_ms );
		}

		if ( null === $safe_http ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_TIMEOUT,
				null,
				$safe_ref,
				$latency_ms
			);
		}

		if ( 401 === $safe_http || 403 === $safe_http ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_AUTH_FAILED,
				$safe_http,
				$safe_ref,
				$latency_ms
			);
		}

		if ( 402 === $safe_http ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED,
				$safe_http,
				$safe_ref,
				$latency_ms
			);
		}

		if ( 429 === $safe_http ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::RATE_LIMITED,
				$safe_http,
				$safe_ref,
				$latency_ms
			);
		}

		if ( $safe_http >= 500 ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE,
				$safe_http,
				$safe_ref,
				$latency_ms
			);
		}

		if ( $safe_http < 200 || $safe_http > 299 || ! is_bool( $parsed_match_flag ) ) {
			return self::indeterminate(
				$provider_slug,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$safe_http,
				$safe_ref,
				$latency_ms
			);
		}

		if ( true === $parsed_match_flag ) {
			return self::matched( $provider_slug, $correlation_id, $safe_http, $safe_ref, $latency_ms );
		}

		return self::mismatched( $provider_slug, $correlation_id, $safe_http, $safe_ref, $latency_ms );
	}

	/**
	 * Whether this result is an authoritative positive `MATCHED` (`VERIFIED`) outcome.
	 */
	public function is_verified_match(): bool {
		return self::OUTCOME_MATCHED === $this->outcome
			&& VerificationStateMachine::STATE_VERIFIED === $this->target_state
			&& VerificationFailureCategory::NONE === $this->failure_category;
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
