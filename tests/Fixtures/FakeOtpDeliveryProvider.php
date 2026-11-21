<?php
/**
 * Deterministic fake SMS OTP delivery provider for automated unit and integration tests only.
 *
 * @package WPIG\Tests\Fixtures
 */

declare(strict_types=1);

namespace WPIG\Tests\Fixtures;

use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Security\SensitiveValue;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\VerificationFailureCategory;

/**
 * Test-only fake implementation of `OtpDeliveryProviderInterface` (Phase P02-B — Section 5).
 *
 * Supports:
 * - Deterministic delivery acceptance (`DELIVERED`) or simulated provider failure (`FAILED`).
 * - Simulated unhandled provider exceptions to verify `OtpChallengeService` fail-closed exception handling.
 * - Optional mid-delivery hook (`$on_deliver_callback`) to simulate concurrent resends, profile mobile rotations,
 *   or late delivery outcomes while an external HTTP request is in flight outside database transactions.
 * - Capturing the dispatched OTP code wrapped in a dedicated `SensitiveValue` copy for test verification
 *   before `OtpChallengeService` wipes the request's `SensitiveValue` buffer.
 */
final class FakeOtpDeliveryProvider implements OtpDeliveryProviderInterface {

	/**
	 * Provider slug (`[a-z0-9_]{2,32}`).
	 *
	 * @var string
	 */
	private string $provider_slug;

	/**
	 * Whether the provider reports as configured.
	 *
	 * @var bool
	 */
	private bool $configured;

	/**
	 * Next failure category to return (`VerificationFailureCategory::NONE` for success).
	 *
	 * @var string
	 */
	private string $next_failure_category = VerificationFailureCategory::NONE;

	/**
	 * Next HTTP status code to return.
	 *
	 * @var int
	 */
	private int $next_http_status = 200;

	/**
	 * Optional exception to throw on next `deliver_otp()` call.
	 *
	 * @var \Throwable|null
	 */
	private ?\Throwable $next_exception = null;

	/**
	 * Optional callback invoked during `deliver_otp()` (`fn(OtpDeliveryRequest $request): void`).
	 *
	 * @var callable|null
	 */
	private $on_deliver_callback = null;

	/**
	 * Total number of `deliver_otp()` invocations.
	 *
	 * @var int
	 */
	private int $deliver_count = 0;

	/**
	 * Last dispatched OTP code captured in its own `SensitiveValue` for test assertions.
	 *
	 * @var SensitiveValue|null
	 */
	private ?SensitiveValue $last_captured_code = null;

	/**
	 * Last challenge ID passed to `deliver_otp()`.
	 *
	 * @var int|null
	 */
	private ?int $last_challenge_id = null;

	/**
	 * Map of `challenge_id => SensitiveValue` captured codes across multiple dispatches.
	 *
	 * @var array<int,SensitiveValue>
	 */
	private array $captured_codes_by_challenge = array();

	/**
	 * Constructor.
	 *
	 * @param string $provider_slug Provider slug (`default 'sandbox_sms'`).
	 * @param bool   $configured    Whether provider is configured (`default true`).
	 */
	public function __construct(
		string $provider_slug = 'sandbox_sms',
		bool $configured = true
	) {
		$this->provider_slug = $provider_slug;
		$this->configured    = $configured;
	}

	/**
	 * Return canonical provider slug.
	 */
	public function get_provider_slug(): string {
		return $this->provider_slug;
	}

	/**
	 * Return human-readable display name.
	 */
	public function get_provider_display_name(): string {
		return 'Fake Test SMS Provider';
	}

	/**
	 * Check whether provider is configured.
	 */
	public function is_configured(): bool {
		return $this->configured;
	}

	/**
	 * Configure whether the provider is ready.
	 *
	 * @param bool $configured Readiness flag.
	 */
	public function set_configured( bool $configured ): void {
		$this->configured = $configured;
	}

	/**
	 * Configure the next delivery call to succeed (`DELIVERED`).
	 *
	 * @param int $http_status 2xx HTTP status code.
	 */
	public function will_succeed( int $http_status = 200 ): void {
		$this->next_failure_category = VerificationFailureCategory::NONE;
		$this->next_http_status      = $http_status;
		$this->next_exception        = null;
	}

	/**
	 * Configure the next delivery call to return a normalized `FAILED` result.
	 *
	 * @param string $failure_category Non-NONE `VerificationFailureCategory::*` constant.
	 * @param int    $http_status      HTTP status code.
	 */
	public function will_fail(
		string $failure_category = VerificationFailureCategory::PROVIDER_UNAVAILABLE,
		int $http_status = 503
	): void {
		$this->next_failure_category = $failure_category;
		$this->next_http_status      = $http_status;
		$this->next_exception        = null;
	}

	/**
	 * Configure the next delivery call to throw an exception (testing service fail-closed catching).
	 *
	 * @param \Throwable $exception Exception to throw.
	 */
	public function will_throw( \Throwable $exception ): void {
		$this->next_exception = $exception;
	}

	/**
	 * Register an optional mid-delivery hook to simulate concurrent activity while external I/O is in flight.
	 *
	 * @param callable|null $callback Callback `fn(OtpDeliveryRequest $request): void`.
	 */
	public function set_on_deliver_callback( ?callable $callback ): void {
		$this->on_deliver_callback = $callback;
	}

	/**
	 * Execute deterministic fake OTP delivery.
	 *
	 * @param OtpDeliveryRequest $request Validated delivery request.
	 * @throws \Throwable When configured via `will_throw()` to simulate provider failures.
	 */
	public function deliver_otp( OtpDeliveryRequest $request ): OtpDeliveryResult {
		++$this->deliver_count;
		$this->last_challenge_id = $request->challenge_id;

		$captured                 = new SensitiveValue( $request->otp_code->reveal() );
		$this->last_captured_code = $captured;
		$this->captured_codes_by_challenge[ $request->challenge_id ] = $captured;

		if ( null !== $this->on_deliver_callback ) {
			( $this->on_deliver_callback )( $request );
		}

		if ( null !== $this->next_exception ) {
			$ex                   = $this->next_exception;
			$this->next_exception = null;
			throw $ex;
		}

		if ( VerificationFailureCategory::NONE !== $this->next_failure_category ) {
			return OtpDeliveryResult::failed(
				$this->provider_slug,
				$request->correlation_id,
				$this->next_failure_category,
				$this->next_http_status,
				'fake_err_' . $this->deliver_count,
				25
			);
		}

		return OtpDeliveryResult::delivered(
			$this->provider_slug,
			$request->correlation_id,
			$this->next_http_status,
			'fake_msg_' . $request->challenge_id,
			15
		);
	}

	/**
	 * Return total `deliver_otp()` call count.
	 */
	public function get_deliver_count(): int {
		return $this->deliver_count;
	}

	/**
	 * Return the last captured OTP code wrapped in `SensitiveValue` (for test verification only).
	 */
	public function get_last_captured_code(): ?SensitiveValue {
		return $this->last_captured_code;
	}

	/**
	 * Return the captured OTP code for a specific challenge ID.
	 *
	 * @param int $challenge_id Challenge ID.
	 */
	public function get_captured_code_for_challenge( int $challenge_id ): ?SensitiveValue {
		return $this->captured_codes_by_challenge[ $challenge_id ] ?? null;
	}

	/**
	 * Return the last challenge ID dispatched.
	 */
	public function get_last_challenge_id(): ?int {
		return $this->last_challenge_id;
	}
}
