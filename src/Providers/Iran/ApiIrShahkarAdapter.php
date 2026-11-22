<?php
/**
 * API.ir Shahkar (`mobile ↔ national_code`) provider adapter (`ApiIrShahkarAdapter`).
 *
 * @package WPIG\Providers\Iran
 */

declare(strict_types=1);

namespace WPIG\Providers\Iran;

use WPIG\Contracts\ShahkarProviderInterface;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\SecureHttpClient;
use WPIG\Security\SensitiveValue;
use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationFailureCategory;

/**
 * Verified Shahkar provider adapter for API.ir (`https://s.api.ir/api/sw1/Shahkar` or `/api/sw1/ShahkarLite`)
 * conforming to `ShahkarProviderInterface` (Phase P02-C — Section 6 & Section 8).
 *
 * Contract Provenance (Verified against `api-ir-v1.json` & `OA-09`..`OA-12`):
 * - Server: `https://s.api.ir`
 * - Endpoints:
 *   - `POST /api/sw1/Shahkar` (`ShahkarReq`: `{"nationalCode": string, "mobile": string, "isCompany": false}`)
 *   - `POST /api/sw1/ShahkarLite` (`ShahkarLiteReq`: `{"nationalCode": string, "mobile": string}`)
 * - Authentication: `Authorization: Bearer <token>` (`WPIG_API_IR_TOKEN`)
 * - Response Schema (`ResultDataOfboolean`):
 *   `{"success": bool, "data": bool|null, "code": int|string, "message": string|null}`
 *
 * Fail-Closed Security & Normalization Rules:
 * - Sandbox/development isolation: When `$request->sandbox_mode === true` and live network execution
 *   in sandbox mode is not explicitly enabled (`$allow_live_calls_in_sandbox === false`), the adapter
 *   fails closed (`PROVIDER_UNAVAILABLE`) before making any outbound HTTP call.
 * - Missing or invalid `WPIG_API_IR_TOKEN` fails closed (`PROVIDER_AUTH_FAILED`).
 * - HTTP 200 alone NEVER yields `MATCHED`:
 *   - `success` MUST be strictly boolean `true` AND `data` MUST be strictly boolean `true` (with zero
 *     contradictory negative `code` or error flags) to return `OUTCOME_MATCHED` (`VERIFIED`).
 *   - `success === true` AND `data === false` returns `OUTCOME_MISMATCHED` (`REJECTED`, `IDENTITY_MISMATCH`).
 *   - `success === false` or non-boolean `data` or contradictory fields (`success === false && data === true`)
 *     fails closed to `OUTCOME_INDETERMINATE` (never `VERIFIED`).
 * - Never directly marks a profile `VERIFIED` or `BOUND`; returns only a provider-neutral `ShahkarMatchResult`.
 * - Wipes all decrypted `national_code`, `mobile`, and `bearer_token` buffers in `finally` blocks.
 */
final class ApiIrShahkarAdapter implements ShahkarProviderInterface {

	public const PROVIDER_SLUG    = ProviderCredentialResolver::PROVIDER_API_IR;
	public const ENDPOINT_SHAHKAR = 'https://s.api.ir/api/sw1/Shahkar';
	public const ENDPOINT_LITE    = 'https://s.api.ir/api/sw1/ShahkarLite';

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
	 * Whether to use `/api/sw1/ShahkarLite` instead of `/api/sw1/Shahkar`.
	 *
	 * @var bool
	 */
	private bool $use_lite_endpoint;

	/**
	 * Whether outbound HTTP calls are permitted when `$request->sandbox_mode === true`.
	 *
	 * Defaults to `false` to prevent accidental live billable calls in sandbox/dev mode (Section 9).
	 *
	 * @var bool
	 */
	private bool $allow_live_calls_in_sandbox;

	/**
	 * Maximum idempotent retries on timeout / HTTP 502/503/504 (`0..2`, default `0`).
	 *
	 * @var int
	 */
	private int $max_retries;

	/**
	 * Constructor.
	 *
	 * @param SecureHttpClient           $http_client                 Hardened HTTPS transport client.
	 * @param ProviderCredentialResolver $credential_resolver         Server-side credential resolver.
	 * @param bool                       $use_lite_endpoint           Use `/api/sw1/ShahkarLite` if true, `/api/sw1/Shahkar` if false.
	 * @param bool                       $allow_live_calls_in_sandbox Allow outbound HTTP calls when request is in sandbox mode (default false).
	 * @param int                        $max_retries                 Bounded retries on timeout/503 (`0..2`, default `0`).
	 */
	public function __construct(
		SecureHttpClient $http_client,
		ProviderCredentialResolver $credential_resolver,
		bool $use_lite_endpoint = false,
		bool $allow_live_calls_in_sandbox = false,
		int $max_retries = 0
	) {
		$this->http_client                 = $http_client;
		$this->credential_resolver         = $credential_resolver;
		$this->use_lite_endpoint           = $use_lite_endpoint;
		$this->allow_live_calls_in_sandbox = $allow_live_calls_in_sandbox;
		$this->max_retries                 = max( 0, min( SecureHttpClient::MAX_ALLOWED_RETRIES, $max_retries ) );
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
		return 'API.ir Shahkar';
	}

	/**
	 * Determine whether a valid `WPIG_API_IR_TOKEN` is configured.
	 */
	public function is_configured(): bool {
		return $this->credential_resolver->has_valid_token( self::PROVIDER_SLUG );
	}

	/**
	 * Execute a Shahkar `mobile ↔ national_code` ownership match inquiry via API.ir.
	 *
	 * @param ShahkarMatchRequest $request Validated, normalized Shahkar request.
	 * @return ShahkarMatchResult Provider-neutral match/mismatch/indeterminate outcome.
	 */
	public function match_mobile_and_national_code( ShahkarMatchRequest $request ): ShahkarMatchResult {
		// 1. Sandbox/production isolation guard (Section 9 & Section 10 #21):
		// Never make accidental live calls to s.api.ir when sandbox_mode is true unless explicitly enabled.
		if ( $request->sandbox_mode && ! $this->allow_live_calls_in_sandbox ) {
			return ShahkarMatchResult::indeterminate(
				self::PROVIDER_SLUG,
				$request->correlation_id,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE
			);
		}

		// 2. Resolve server-side Bearer token; fail closed if missing or invalid.
		$token = $this->credential_resolver->get_bearer_token( self::PROVIDER_SLUG );
		if ( ! $token instanceof SensitiveValue ) {
			return ShahkarMatchResult::indeterminate(
				self::PROVIDER_SLUG,
				$request->correlation_id,
				VerificationFailureCategory::PROVIDER_AUTH_FAILED
			);
		}

		$raw_nc  = null;
		$raw_mob = null;

		try {
			if ( $request->national_code->is_wiped() || $request->mobile->is_wiped() ) {
				return ShahkarMatchResult::indeterminate(
					self::PROVIDER_SLUG,
					$request->correlation_id,
					VerificationFailureCategory::INVALID_INPUT
				);
			}

			$raw_nc  = $request->national_code->reveal();
			$raw_mob = $request->mobile->reveal();

			$payload = $this->use_lite_endpoint
				? array(
					'nationalCode' => $raw_nc,
					'mobile'       => $raw_mob,
				)
				: array(
					'nationalCode' => $raw_nc,
					'mobile'       => $raw_mob,
					'isCompany'    => false,
				);

			$endpoint = $this->use_lite_endpoint ? self::ENDPOINT_LITE : self::ENDPOINT_SHAHKAR;

			$http_response = $this->http_client->post_json(
				$endpoint,
				$token,
				$payload,
				$request->correlation_id,
				$request->idempotency_key,
				true,
				$this->max_retries
			);
		} finally {
			$token->wipe();
			if ( function_exists( 'sodium_memzero' ) ) {
				if ( is_string( $raw_nc ) ) {
					sodium_memzero( $raw_nc );
				}
				if ( is_string( $raw_mob ) ) {
					sodium_memzero( $raw_mob );
				}
			}
		}

		return $this->parse_response( $request->correlation_id, $http_response );
	}

	/**
	 * Parse and validate an `HttpResponse` from API.ir `ResultDataOfboolean` into a `ShahkarMatchResult`.
	 *
	 * @param string                       $correlation_id UUID v4 correlation ID.
	 * @param \WPIG\Providers\HttpResponse $http_response  Normalized transport response.
	 */
	private function parse_response(
		string $correlation_id,
		\WPIG\Providers\HttpResponse $http_response
	): ShahkarMatchResult {
		$body       = $http_response->decoded_json;
		$http_code  = $http_response->http_status;
		$latency_ms = $http_response->latency_ms;
		$ref        = $http_response->header_reference;

		if ( is_array( $body ) && null === $ref ) {
			$ref = $this->extract_optional_body_reference( $body );
		}

		if ( ! $http_response->transport_ok || null === $body || null === $http_code || $http_code < 200 || $http_code > 299 ) {
			$failure_cat = VerificationFailureCategory::NONE !== $http_response->failure_category
				? $http_response->failure_category
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;

			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				$failure_cat,
				$ref,
				$latency_ms
			);
		}

		// Require strict boolean `success` field in ResultDataOfboolean.
		if ( ! array_key_exists( 'success', $body ) || ! is_bool( $body['success'] ) ) {
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$ref,
				$latency_ms
			);
		}

		$is_success = $body['success'];
		$code_val   = $body['code'] ?? null;
		$has_data   = array_key_exists( 'data', $body );
		$data_val   = $body['data'] ?? null;

		// Validate optional `code` field if present (`int` or numeric string per ResultDataOfboolean).
		if ( null !== $code_val ) {
			if ( ! is_int( $code_val ) && ! ( is_string( $code_val ) && 1 === preg_match( '/^-?(?:0|[1-9]\d*)$/', trim( $code_val ) ) ) ) {
				return ShahkarMatchResult::from_normalized_provider_response(
					self::PROVIDER_SLUG,
					$correlation_id,
					$http_code,
					null,
					VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
					$ref,
					$latency_ms
				);
			}
		}

		// Contradictory fields check (Section 6 & Section 10 #6):
		// 1) If `success === false`, `data === true` is contradictory -> PROVIDER_MALFORMED_RESPONSE.
		// 2) If `success === true`, a negative error `code` (`< 0`) or HTTP error-shaped `code` (`>= 400`)
		// or a non-empty `error` / `error_code` property is contradictory -> PROVIDER_MALFORMED_RESPONSE.
		if ( ! $is_success ) {
			if ( true === $data_val ) {
				return ShahkarMatchResult::from_normalized_provider_response(
					self::PROVIDER_SLUG,
					$correlation_id,
					$http_code,
					null,
					VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
					$ref,
					$latency_ms
				);
			}

			$mapped_failure = $this->classify_api_ir_failure_code( $code_val );
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				$mapped_failure,
				$ref,
				$latency_ms
			);
		}

		// Here $is_success === true.
		$numeric_code = null !== $code_val ? (int) $code_val : 0;
		if (
			$numeric_code < 0
			|| $numeric_code >= 400
			|| ( isset( $body['error_code'] ) && '' !== $body['error_code'] )
			|| ( isset( $body['error'] ) && false !== $body['error'] )
		) {
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$ref,
				$latency_ms
			);
		}

		// `data` MUST be present and strictly boolean (`true` or `false`).
		if ( ! $has_data || ! is_bool( $data_val ) ) {
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$ref,
				$latency_ms
			);
		}

		return ShahkarMatchResult::from_normalized_provider_response(
			self::PROVIDER_SLUG,
			$correlation_id,
			$http_code,
			$data_val,
			null,
			$ref,
			$latency_ms
		);
	}

	/**
	 * Map an API.ir `ResultDataOfboolean` failure `code` (when `success === false`) to a safe `VerificationFailureCategory`.
	 *
	 * Per `OA-09`, unknown or undocumented numeric codes fail closed to `PROVIDER_UNAVAILABLE` (never `VERIFIED`).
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
	 * Extract an optional provider reference (`referenceId`, `trackId`, `requestId`) from the response body
	 * if present, allowing `ShahkarMatchResult::from_normalized_provider_response()` to validate it.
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
}
