<?php
/**
 * Provider-neutral contract for SMS OTP challenge delivery.
 *
 * @package WPIG\Contracts
 */

declare(strict_types=1);

namespace WPIG\Contracts;

use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;

/**
 * Defines the provider-neutral interface for delivering a server-generated
 * SMS OTP challenge code to a normalized mobile number (Section 4).
 *
 * Security & Trust Boundary Invariants:
 * - WP Identity Guard generates, hashes (`wpig:v1:otp_challenge`), and verifies the OTP
 *   code locally inside `wpig_otp_challenges`.
 * - The SMS delivery provider is an untrusted transport channel only and is NEVER
 *   trusted to determine mobile possession or identity ownership.
 * - Adapters must normalize transport errors into `OtpDeliveryResult` without leaking
 *   raw provider HTTP payloads, API keys, or recipient mobile numbers in exceptions or logs.
 */
interface OtpDeliveryProviderInterface {

	/**
	 * Return the canonical lowercase provider identifier (`[a-z0-9_]{2,32}`, e.g. `'api_ir'`, `'zohal'`).
	 */
	public function get_provider_slug(): string;

	/**
	 * Return the human-readable provider display name for safe admin diagnostics.
	 */
	public function get_provider_display_name(): string;

	/**
	 * Determine whether the provider adapter has valid runtime configuration ready for dispatch.
	 */
	public function is_configured(): bool;

	/**
	 * Deliver a server-generated OTP challenge to the normalized recipient mobile number.
	 *
	 * Implementations must fail closed by returning `OtpDeliveryResult::failed()` with a
	 * normalized `VerificationFailureCategory` rather than throwing raw transport exceptions
	 * containing provider payloads or credentials.
	 *
	 * @param OtpDeliveryRequest $request Validated, normalized OTP delivery request.
	 * @return OtpDeliveryResult Normalized provider-neutral delivery outcome.
	 */
	public function deliver_otp( OtpDeliveryRequest $request ): OtpDeliveryResult;
}
