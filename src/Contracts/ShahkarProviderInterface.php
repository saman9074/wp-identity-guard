<?php
/**
 * Provider-neutral contract for Iranian Shahkar (`mobile ↔ national_code`) ownership matching.
 *
 * @package WPIG\Contracts
 */

declare(strict_types=1);

namespace WPIG\Contracts;

use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;

/**
 * Defines the provider-neutral interface for checking whether a normalized
 * Iranian mobile number (`09XXXXXXXXX`) belongs to the holder of a normalized
 * 10-digit Iranian national code via Shahkar inquiry (Section 4).
 *
 * Security & Trust Boundary Invariants:
 * - Callers must verify user authentication, Multisite blog membership, active user consent
 *   (`wpig_consents`), and mobile OTP possession BEFORE invoking a Shahkar provider.
 * - Implementations must validate the provider's response structure strictly and map it
 *   via `ShahkarMatchResult::from_normalized_provider_response()`, failing closed to
 *   `OUTCOME_INDETERMINATE` (`PROVIDER_MALFORMED_RESPONSE` / `UNAVAILABLE`) on any
 *   malformed, ambiguous, or non-2xx response.
 * - Raw provider request/response payloads and API credentials must never be exposed
 *   to the application layer, stored in the database, or written to logs.
 */
interface ShahkarProviderInterface {

	/**
	 * Return the canonical lowercase provider identifier (`[a-z0-9_]{2,32}`, e.g. `'api_ir'`, `'zohal'`).
	 */
	public function get_provider_slug(): string;

	/**
	 * Return the human-readable provider display name for safe admin diagnostics.
	 */
	public function get_provider_display_name(): string;

	/**
	 * Determine whether the provider adapter has valid runtime configuration ready for inquiries.
	 */
	public function is_configured(): bool;

	/**
	 * Execute a Shahkar `mobile ↔ national_code` ownership match inquiry.
	 *
	 * @param ShahkarMatchRequest $request Validated, normalized, version-bound Shahkar request.
	 * @return ShahkarMatchResult Validated, provider-neutral match/mismatch/indeterminate outcome.
	 */
	public function match_mobile_and_national_code( ShahkarMatchRequest $request ): ShahkarMatchResult;
}
