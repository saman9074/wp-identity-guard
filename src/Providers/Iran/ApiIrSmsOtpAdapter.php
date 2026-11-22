<?php
/**
 * API.ir SMS OTP delivery provider adapter (`ApiIrSmsOtpAdapter`).
 *
 * @package WPIG\Providers\Iran
 */

declare(strict_types=1);

namespace WPIG\Providers\Iran;

use WPIG\Audit\AuditService;
use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\SecureHttpClient;
use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\VerificationFailureCategory;

/**
 * Verified SMS OTP delivery provider adapter for API.ir (`https://s.api.ir/api/sw1/SmsOTP`)
 * conforming to `OtpDeliveryProviderInterface` (Phase P02-C — Section 7 & Section 8).
 *
 * Contract Provenance (Verified against `api-ir-v1.json` & `openapi-validation.md` §Operation mapping):
 * - Server: `https://s.api.ir`
 * - Endpoint: `POST /api/sw1/SmsOTP`
 * - Authentication: `Authorization: Bearer <token>` (`WPIG_API_IR_TOKEN`)
 * - Request Schema (`SmsOTPReq`):
 *   `{"code": string, "mobile": string, "template": int|string (0..4, default 1)}`
 * - Response Schema (`ResultDataOfboolean`):
 *   `{"success": bool, "data": bool|null, "code": int|string, "message": string|null}`
 *
 * Security & Retry Invariants:
 * - Non-idempotent SMS dispatch: NEVER retried automatically (`$idempotent_retry_allowed = false`, `$max_retries = 0`)
 *   to prevent duplicate SMS deliveries, user confusion, and double billing (Section 8).
 * - Sandbox/development isolation: When `$request->sandbox_mode === true` and live network execution
 *   in sandbox mode is not explicitly enabled (`$allow_live_calls_in_sandbox === false`), fails closed
 *   (`PROVIDER_UNAVAILABLE`) before making any outbound HTTP call.
 * - Requires HTTP 2xx AND strict `success === true` AND strict `data === true` with zero contradictory error fields
 *   to return `OtpDeliveryResult::delivered()`.
 * - Delivery acceptance (`DELIVERED`) NEVER proves mobile possession or authorizes identity binding
 *   (`OtpDeliveryResult::can_authorize_identity_binding()` is always `false`).
 * - Wipes all decrypted `mobile`, `otp_code`, and `bearer_token` buffers in `finally` blocks.
 */
final class ApiIrSmsOtpAdapter implements OtpDeliveryProviderInterface {

	public const PROVIDER_SLUG    = ProviderCredentialResolver::PROVIDER_API_IR;
	public const ENDPOINT_SMS_OTP = 'https://s.api.ir/api/sw1/SmsOTP';

	/**
	 * Validated template IDs documented in `SmsOTPReq` (`0..4`, default `1`).
	 */
	public const DEFAULT_TEMPLATE_ID = 1;
	public const MIN_TEMPLATE_ID     = 0;
	public const MAX_TEMPLATE_ID     = 4;

	/**
	 * Hardened WordPress HTTPS transport client.
	 *
	 * @var SecureHttpClient
	 */
	private SecureHttpClient $http_client;

	/**
	 * Server-side provider credential resolver.
	 *
	 * @var ProviderCredentialResolver
	 */
	private ProviderCredentialResolver $credential_resolver;

	/**
	 * API.ir SMS OTP template ID (`0..4`, default `1`).
	 *
	 * @var int
	 */
	private int $template_id;

	/**
	 * Whether outbound HTTP calls are permitted when `$request->sandbox_mode === true`.
	 *
	 * @var bool
	 */
	private bool $allow_live_calls_in_sandbox;

	/**
	 * Constructor.
	 *
	 * @param SecureHttpClient           $http_client                 Hardened HTTPS transport client.
	 * @param ProviderCredentialResolver $credential_resolver         Server-side credential resolver.
	 * @param int                        $template_id                 API.ir SMS template (`0..4`, default `1`).
	 * @param bool                       $allow_live_calls_in_sandbox Allow outbound HTTP calls when request is in sandbox mode (default false).
	 */
	public function __construct(
		SecureHttpClient $http_client,
		ProviderCredentialResolver $credential_resolver,
		int $template_id = self::DEFAULT_TEMPLATE_ID,
		bool $allow_live_calls_in_sandbox = false
	) {
		$this->http_client                 = $http_client;
		$this->credential_resolver         = $credential_resolver;
		$this->template_id                 = max( self::MIN_TEMPLATE_ID, min( self::MAX_TEMPLATE_ID, $template_id ) );
		$this->allow_live_calls_in_sandbox = $allow_live_calls_in_sandbox;
	}

	/**
	 * Return canonical provider slug (`'api_ir'`).
	 */
	public function get_provider_slug(): string {
		return self::PROVIDER_SLUG;
	}

	/**
	 * Return human-readable display name.
	 */
	public function get_provider_display_name(): string {
		return 'API.ir SMS OTP';
	}

	/**
	 * Determine whether a valid `WPIG_API_IR_TOKEN` is configured.
	 */
	public function is_configured(): bool {
		return $this->credential_resolver->has_valid_token( self::PROVIDER_SLUG );
	}

	/**
	 * Deliver a server-generated OTP challenge via API.ir `POST /api/sw1/SmsOTP`.
	 *
	 * @param OtpDeliveryRequest $request Validated, normalized OTP delivery request.
	 * @return OtpDeliveryResult Provider-neutral delivery result (`can_authorize_identity_binding() === false`).
	 */
	public function deliver_otp( OtpDeliveryRequest $request ): OtpDeliveryResult {
		// 1. Sandbox/production isolation guard (Section 9 & Section 10 #21).
		if ( $request->sandbox_mode && ! $this->allow_live_calls_in_sandbox ) {
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$request->correlation_id,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE
			);
		}

		// 2. Resolve server-side Bearer token; fail closed if missing or invalid.
		$token = $this->credential_resolver->get_bearer_token( self::PROVIDER_SLUG );
		if ( ! $token instanceof SensitiveValue ) {
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$request->correlation_id,
				VerificationFailureCategory::PROVIDER_AUTH_FAILED
			);
		}

		$raw_mobile = null;
		$raw_code   = null;

		try {
			if ( $request->mobile->is_wiped() || $request->otp_code->is_wiped() ) {
				return OtpDeliveryResult::failed(
					self::PROVIDER_SLUG,
					$request->correlation_id,
					VerificationFailureCategory::INVALID_INPUT
				);
			}

			$raw_mobile = $request->mobile->reveal();
			$raw_code   = $request->otp_code->reveal();

			$payload = array(
				'code'     => $raw_code,
				'mobile'   => $raw_mobile,
				'template' => $this->template_id,
			);

			// Non-idempotent SMS dispatch: $idempotent_retry_allowed = false, $max_retries = 0.
			$http_response = $this->http_client->post_json(
				self::ENDPOINT_SMS_OTP,
				$token,
				$payload,
				$request->correlation_id,
				null,
				false,
				0
			);
		} finally {
			$token->wipe();
			if ( function_exists( 'sodium_memzero' ) ) {
				if ( is_string( $raw_mobile ) ) {
					sodium_memzero( $raw_mobile );
				}
				if ( is_string( $raw_code ) ) {
					sodium_memzero( $raw_code );
				}
			}
		}

		return $this->parse_response( $request->correlation_id, $http_response );
	}

	/**
	 * Parse and validate an `HttpResponse` from API.ir `ResultDataOfboolean` into an `OtpDeliveryResult`.
	 *
	 * @param string                       $correlation_id UUID v4 correlation ID.
	 * @param \WPIG\Providers\HttpResponse $http_response  Normalized transport response.
	 */
	private function parse_response(
		string $correlation_id,
		\WPIG\Providers\HttpResponse $http_response
	): OtpDeliveryResult {
		$body       = $http_response->decoded_json;
		$http_code  = $http_response->http_status;
		$latency_ms = $http_response->latency_ms;
		$ref        = $http_response->header_reference;

		if ( is_array( $body ) && null === $ref ) {
			$candidate_ref = $this->extract_optional_body_reference( $body );
			if ( null !== $candidate_ref ) {
				if ( ! $this->is_safe_provider_reference( $candidate_ref ) ) {
					return OtpDeliveryResult::failed(
						self::PROVIDER_SLUG,
						$correlation_id,
						VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
						$http_code,
						null,
						$latency_ms
					);
				}
				$ref = $candidate_ref;
			}
		}

		if ( ! $http_response->transport_ok || null === $body || null === $http_code || $http_code < 200 || $http_code > 299 ) {
			$failure_cat = VerificationFailureCategory::NONE !== $http_response->failure_category
				? $http_response->failure_category
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;

			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$correlation_id,
				$failure_cat,
				$http_code,
				$ref,
				$latency_ms
			);
		}

		if ( ! array_key_exists( 'success', $body ) || ! is_bool( $body['success'] ) ) {
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$http_code,
				$ref,
				$latency_ms
			);
		}

		$is_success = $body['success'];
		$code_val   = $body['code'] ?? null;
		$has_data   = array_key_exists( 'data', $body );
		$data_val   = $body['data'] ?? null;

		if ( null !== $code_val ) {
			if ( ! is_int( $code_val ) && ! ( is_string( $code_val ) && 1 === preg_match( '/^-?(?:0|[1-9]\d*)$/', trim( $code_val ) ) ) ) {
				return OtpDeliveryResult::failed(
					self::PROVIDER_SLUG,
					$correlation_id,
					VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
					$http_code,
					$ref,
					$latency_ms
				);
			}
		}

		if ( ! $is_success ) {
			if ( true === $data_val ) {
				return OtpDeliveryResult::failed(
					self::PROVIDER_SLUG,
					$correlation_id,
					VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
					$http_code,
					$ref,
					$latency_ms
				);
			}

			$failure = $this->classify_api_ir_failure_code( $code_val );
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$correlation_id,
				$failure,
				$http_code,
				$ref,
				$latency_ms
			);
		}

		$numeric_code = null !== $code_val ? (int) $code_val : 0;
		if (
			$numeric_code < 0
			|| $numeric_code >= 400
			|| ( isset( $body['error_code'] ) && '' !== $body['error_code'] )
			|| ( isset( $body['error'] ) && false !== $body['error'] )
		) {
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$http_code,
				$ref,
				$latency_ms
			);
		}

		if ( ! $has_data || ! is_bool( $data_val ) ) {
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$http_code,
				$ref,
				$latency_ms
			);
		}

		if ( false === $data_val ) {
			return OtpDeliveryResult::failed(
				self::PROVIDER_SLUG,
				$correlation_id,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE,
				$http_code,
				$ref,
				$latency_ms
			);
		}

		return OtpDeliveryResult::delivered(
			self::PROVIDER_SLUG,
			$correlation_id,
			$http_code,
			$ref,
			$latency_ms
		);
	}

	/**
	 * Map an API.ir `ResultDataOfboolean` failure `code` to a safe `VerificationFailureCategory`.
	 *
	 * @param int|string|null $code Parsed numeric code.
	 */
	private function classify_api_ir_failure_code( int|string|null $code ): string {
		if ( null === $code ) {
			return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
		}

		$num = (int) $code;
		if ( 400 === $num || 422 === $num ) {
			return VerificationFailureCategory::INVALID_INPUT;
		}
		if ( 401 === $num || 403 === $num ) {
			return VerificationFailureCategory::PROVIDER_AUTH_FAILED;
		}
		if ( 402 === $num ) {
			return VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED;
		}
		if ( 429 === $num ) {
			return VerificationFailureCategory::RATE_LIMITED;
		}
		if ( 408 === $num || 504 === $num ) {
			return VerificationFailureCategory::PROVIDER_TIMEOUT;
		}

		return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
	}

	/**
	 * Extract an optional provider reference from the response body if present.
	 *
	 * @param array<string,mixed> $body Decoded JSON object.
	 */
	private function extract_optional_body_reference( array $body ): ?string {
		foreach ( array( 'referenceId', 'trackId', 'requestId', 'reference_id', 'track_id' ) as $key ) {
			if ( isset( $body[ $key ] ) && ( is_string( $body[ $key ] ) || is_int( $body[ $key ] ) ) ) {
				$str = trim( (string) $body[ $key ] );
				if ( '' !== $str ) {
					return $str;
				}
			}
		}
		return null;
	}

	/**
	 * Validate that a candidate provider reference matches `[A-Za-z0-9._:-]{1,128}` and contains no PII/OTP/secrets.
	 *
	 * @param string $reference Candidate provider reference.
	 */
	private function is_safe_provider_reference( string $reference ): bool {
		if ( 1 !== preg_match( '/^[A-Za-z0-9._:-]{1,128}$/', $reference ) ) {
			return false;
		}

		try {
			AuditService::assert_no_sensitive_string( $reference );
			return true;
		} catch ( ValidationException ) {
			return false;
		}
	}
}
