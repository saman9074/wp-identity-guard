<?php
/**
 * Immutable, sanitized response DTO returned by `SecureHttpClient`.
 *
 * @package WPIG\Providers
 */

declare(strict_types=1);

namespace WPIG\Providers;

use WPIG\Security\SensitiveValue;
use WPIG\Verification\VerificationFailureCategory;

/**
 * Encapsulates the parsed JSON associative array and safe transport metadata from an
 * outbound HTTPS call executed via `SecureHttpClient` (Phase P02-C — Section 4).
 *
 * Security Invariants:
 * - Never stores the raw unparsed response body string or raw transport error strings.
 * - Redacts `decoded_json` in `__debugInfo()` and `__toString()` so accidental logging
 *   or dumping of an `HttpResponse` object cannot leak provider payloads.
 */
final class HttpResponse {

	/**
	 * Whether the HTTP transport succeeded, returned an allowlisted JSON Content-Type,
	 * stayed within size bounds, and decoded cleanly into a JSON object (`array`).
	 *
	 * @var bool
	 */
	public readonly bool $transport_ok;

	/**
	 * HTTP status code (`100..599` or `null` on timeout/DNS/TLS/SSRF/transaction block).
	 *
	 * @var int|null
	 */
	public readonly ?int $http_status;

	/**
	 * Decoded top-level JSON associative array (or `null` on transport/parse failure).
	 *
	 * @var array<string,mixed>|null
	 */
	public readonly ?array $decoded_json;

	/**
	 * Normalized failure category (`VerificationFailureCategory::NONE` when `$transport_ok` is `true` and status is 2xx).
	 *
	 * @var string
	 */
	public readonly string $failure_category;

	/**
	 * Measured request duration in milliseconds (`>= 0`).
	 *
	 * @var int
	 */
	public readonly int $latency_ms;

	/**
	 * Optional sanitized opaque tracking reference extracted from response headers (`[A-Za-z0-9._:-]{1,128}`).
	 *
	 * @var string|null
	 */
	public readonly ?string $header_reference;

	/**
	 * Constructor.
	 *
	 * @param bool                     $transport_ok     Whether transport + JSON parsing succeeded.
	 * @param int|null                 $http_status      HTTP status code (`100..599` or `null`).
	 * @param array<string,mixed>|null $decoded_json     Decoded JSON object map.
	 * @param string                   $failure_category Normalized `VerificationFailureCategory::*` constant.
	 * @param int                      $latency_ms       Latency in milliseconds (`>= 0`).
	 * @param string|null              $header_reference Optional sanitized header request ID.
	 */
	public function __construct(
		bool $transport_ok,
		?int $http_status,
		?array $decoded_json,
		string $failure_category = VerificationFailureCategory::NONE,
		int $latency_ms = 0,
		?string $header_reference = null
	) {
		$this->transport_ok     = $transport_ok;
		$this->http_status      = $http_status;
		$this->decoded_json     = $decoded_json;
		$this->failure_category = $failure_category;
		$this->latency_ms       = max( 0, $latency_ms );
		$this->header_reference = $header_reference;
	}

	/**
	 * Redact accidental string casts.
	 */
	public function __toString(): string {
		return SensitiveValue::REDACTED;
	}

	/**
	 * Redact decoded JSON payload from debug dumps.
	 *
	 * @return array<string,int|string|bool|null>
	 */
	public function __debugInfo(): array {
		return array(
			'transport_ok'     => $this->transport_ok,
			'http_status'      => $this->http_status,
			'decoded_json'     => null !== $this->decoded_json ? SensitiveValue::REDACTED : null,
			'failure_category' => $this->failure_category,
			'latency_ms'       => $this->latency_ms,
			'header_reference' => $this->header_reference,
		);
	}
}
