<?php
/**
 * Zohal Shahkar (`mobile ↔ national_code`) provider adapter (`ZohalShahkarAdapter`).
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
 * Verified Shahkar provider adapter for Zohal (`https://service.zohal.io/api/v0/services/inquiry/shahkar`)
 * conforming to `ShahkarProviderInterface` (Phase P02-C — Section 6 & Section 8).
 *
 * Contract Provenance (Verified against `zohal-api-1.json` & `OA-01`, `OA-02`, `OA-04`, `OA-06`..`OA-08`):
 * - Server: `https://service.zohal.io`
 * - Operation: `shahkar-inquiry` (`POST /api/v0/services/inquiry/shahkar`)
 * - Content-Type: `application/json` (`OA-08`)
 * - Request Schema (`ShahkarMatchPhoneNumberNationalId`):
 *   `{"mobile": string (11 chars), "national_code": string (10 chars)}`
 * - Authentication: `Authorization: Bearer <token>` (`WPIG_ZOHAL_TOKEN`) (`OA-01`)
 * - Response Schema (`ZohalResponse[ZohalMatchedResponse]`):
 *   `{"result": 1|4|5|6, "response_body": {"data": {"matched": bool}|null|array, "message": string, "error_code": string|null}}`
 *
 * Fail-Closed Security & Normalization Rules:
 * - Sandbox/development isolation: When `$request->sandbox_mode === true` and live network execution
 *   in sandbox mode is not explicitly enabled (`$allow_live_calls_in_sandbox === false`), the adapter
 *   fails closed (`PROVIDER_UNAVAILABLE`) before making any outbound HTTP call.
 * - Missing or invalid `WPIG_ZOHAL_TOKEN` fails closed (`PROVIDER_AUTH_FAILED`).
 * - Per `OA-04` and `OA-05`, outer `result === 1` or HTTP 200 alone NEVER yields `MATCHED`:
 *   - Requires HTTP 2xx AND `result === 1` AND `response_body.error_code === null` (or empty) AND
 *     `response_body.data` is an associative array with strictly boolean `matched` (`true` -> `OUTCOME_MATCHED`, `false` -> `OUTCOME_MISMATCHED`).
 *   - Any contradictory payload (e.g. `result === 1` with a non-null `error_code`, or `result !== 1` with `matched === true`)
 *     fails closed to `OUTCOME_INDETERMINATE` (`PROVIDER_MALFORMED_RESPONSE`).
 *   - Classifies `result` (`1`, `4`, `5`, `6`), `http_status`, and `error_code` together (`OA-04`):
 *     - HTTP 400 + `result = 6` (`min_length`, `max_length`, `blank`, `invalid`) -> `INVALID_INPUT`
 *     - HTTP 503 + `result = 6` (`service_unavailable`) or HTTP 500 + `result = 5` (`internal_error`) -> `PROVIDER_UNAVAILABLE`
 * - Never directly marks a profile `VERIFIED` or `BOUND`; returns only a provider-neutral `ShahkarMatchResult`.
 * - Wipes all decrypted `national_code`, `mobile`, and `bearer_token` buffers in `finally` blocks.
 */
final class ZohalShahkarAdapter implements ShahkarProviderInterface {

	public const PROVIDER_SLUG    = ProviderCredentialResolver::PROVIDER_ZOHAL;
	public const ENDPOINT_SHAHKAR = 'https://service.zohal.io/api/v0/services/inquiry/shahkar';

	/**
	 * Zohal `ResultEnum` integer constants from `zohal-api-1.json`.
	 */
	public const RESULT_SUCCESS       = 1;
	public const RESULT_INVALID_REQ   = 4;
	public const RESULT_INTERNAL_ERR  = 5;
	public const RESULT_INPUT_OR_DOWN = 6;

	/**
	 * Validated input-error codes documented on Zohal 400 responses.
	 *
	 * @var list<string>
	 */
	private const INPUT_ERROR_CODES = array(
		'min_length',
		'max_length',
		'blank',
		'invalid',
		'invalid_input',
		'national_code_not_valid',
		'mobile_not_valid',
	);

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
	 * Whether outbound HTTP calls are permitted when `$request->sandbox_mode === true`.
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
	 * @param bool                       $allow_live_calls_in_sandbox Allow outbound HTTP calls when request is in sandbox mode (default false).
	 * @param int                        $max_retries                 Bounded retries on timeout/503 (`0..2`, default `0`).
	 */
	public function __construct(
		SecureHttpClient $http_client,
		ProviderCredentialResolver $credential_resolver,
		bool $allow_live_calls_in_sandbox = false,
		int $max_retries = 0
	) {
		$this->http_client                 = $http_client;
		$this->credential_resolver         = $credential_resolver;
		$this->allow_live_calls_in_sandbox = $allow_live_calls_in_sandbox;
		$this->max_retries                 = max( 0, min( SecureHttpClient::MAX_ALLOWED_RETRIES, $max_retries ) );
	}

	/**
	 * Return canonical provider slug (`'zohal'`).
	 */
	public function get_provider_slug(): string {
		return self::PROVIDER_SLUG;
	}

	/**
	 * Return human-readable display name.
	 */
	public function get_provider_display_name(): string {
		return 'Zohal Shahkar';
	}

	/**
	 * Determine whether a valid `WPIG_ZOHAL_TOKEN` is configured.
	 */
	public function is_configured(): bool {
		return $this->credential_resolver->has_valid_token( self::PROVIDER_SLUG );
	}

	/**
	 * Execute a Shahkar `mobile ↔ national_code` ownership match inquiry via Zohal.
	 *
	 * @param ShahkarMatchRequest $request Validated, normalized Shahkar request.
	 * @return ShahkarMatchResult Provider-neutral match/mismatch/indeterminate outcome.
	 */
	public function match_mobile_and_national_code( ShahkarMatchRequest $request ): ShahkarMatchResult {
		// 1. Sandbox/production isolation guard (Section 9 & Section 10 #21).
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

			// Exact Zohal ShahkarMatchPhoneNumberNationalId property names (`mobile`, `national_code`).
			$payload = array(
				'mobile'        => $raw_mob,
				'national_code' => $raw_nc,
			);

			$http_response = $this->http_client->post_json(
				self::ENDPOINT_SHAHKAR,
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
	 * Parse and validate an `HttpResponse` from Zohal `ZohalResponse[ZohalMatchedResponse]` into a `ShahkarMatchResult`.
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

		// Handle non-2xx HTTP status or transport failure using both HTTP status and Zohal `result` / `error_code` (`OA-04`).
		if ( ! $http_response->transport_ok || null === $http_code || $http_code < 200 || $http_code > 299 ) {
			$classified = $this->classify_non_2xx_zohal_response( $http_code, $body, $http_response->failure_category );
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				$classified,
				$ref,
				$latency_ms
			);
		}

		if ( null === $body || ! array_key_exists( 'result', $body ) || ! is_int( $body['result'] ) ) {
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

		if ( ! isset( $body['response_body'] ) || ! is_array( $body['response_body'] ) ) {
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

		$result_enum   = $body['result'];
		$response_body = $body['response_body'];
		$error_code    = $response_body['error_code'] ?? null;

		if ( null !== $error_code && ! is_string( $error_code ) ) {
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

		$clean_error_code = is_string( $error_code ) ? strtolower( trim( $error_code ) ) : '';
		$data_node        = $response_body['data'] ?? null;
		$has_matched_bool = is_array( $data_node )
			&& array_key_exists( 'matched', $data_node )
			&& is_bool( $data_node['matched'] );

		// Contradictory fields check (Section 6 & Section 10 #6):
		// 1) If `result !== 1`, having `data.matched === true` is contradictory -> PROVIDER_MALFORMED_RESPONSE.
		// 2) If `result === 1` AND `error_code` is non-empty AND `data.matched === true`, contradictory -> PROVIDER_MALFORMED_RESPONSE.
		if ( self::RESULT_SUCCESS !== $result_enum ) {
			if ( $has_matched_bool && true === $data_node['matched'] ) {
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

			$failure = $this->classify_zohal_result_and_error_code( $result_enum, $http_code, $clean_error_code );
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				$failure,
				$ref,
				$latency_ms
			);
		}

		// Here $result_enum === 1 (RESULT_SUCCESS).
		// Per OA-05, Zohal may return outer `result = 1` with `data = null` and a domain `error_code`!
		if ( '' !== $clean_error_code ) {
			if ( $has_matched_bool ) {
				// Contradictory: both an error_code and a boolean matched flag are present on result=1.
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

			$failure = $this->classify_zohal_result_and_error_code( $result_enum, $http_code, $clean_error_code );
			return ShahkarMatchResult::from_normalized_provider_response(
				self::PROVIDER_SLUG,
				$correlation_id,
				$http_code,
				null,
				$failure,
				$ref,
				$latency_ms
			);
		}

		if ( ! $has_matched_bool ) {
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
			$data_node['matched'],
			null,
			$ref,
			$latency_ms
		);
	}

	/**
	 * Classify a non-2xx Zohal response combining HTTP status code and optional parsed JSON body (`OA-04`).
	 *
	 * @param int|null                 $http_code        HTTP status code.
	 * @param array<string,mixed>|null $body             Optional parsed JSON error object.
	 * @param string                   $default_category Default category from `SecureHttpClient`.
	 */
	private function classify_non_2xx_zohal_response(
		?int $http_code,
		?array $body,
		string $default_category
	): string {
		if ( null === $http_code ) {
			return VerificationFailureCategory::NONE !== $default_category
				? $default_category
				: VerificationFailureCategory::PROVIDER_TIMEOUT;
		}

		if ( 401 === $http_code || 403 === $http_code ) {
			return VerificationFailureCategory::PROVIDER_AUTH_FAILED;
		}
		if ( 402 === $http_code ) {
			return VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED;
		}
		if ( 429 === $http_code ) {
			return VerificationFailureCategory::RATE_LIMITED;
		}
		if ( 408 === $http_code || 504 === $http_code ) {
			return VerificationFailureCategory::PROVIDER_TIMEOUT;
		}
		if ( $http_code >= 500 ) {
			return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
		}

		$result_enum = isset( $body['result'] ) && is_int( $body['result'] ) ? $body['result'] : null;
		$err_code    = isset( $body['response_body'] ) && is_array( $body['response_body'] ) && isset( $body['response_body']['error_code'] ) && is_string( $body['response_body']['error_code'] )
			? strtolower( trim( $body['response_body']['error_code'] ) )
			: '';

		if ( null !== $result_enum || '' !== $err_code ) {
			return $this->classify_zohal_result_and_error_code( $result_enum ?? 0, $http_code, $err_code );
		}

		if ( 400 === $http_code || 422 === $http_code ) {
			return VerificationFailureCategory::INVALID_INPUT;
		}

		return VerificationFailureCategory::NONE !== $default_category
			? $default_category
			: VerificationFailureCategory::PROVIDER_UNAVAILABLE;
	}

	/**
	 * Map Zohal `(result, http_status, error_code)` to a safe `VerificationFailureCategory` (`OA-04`, `OA-05`).
	 *
	 * @param int    $result_enum Zohal `result` integer (`1`, `4`, `5`, `6`).
	 * @param int    $http_code   HTTP status code.
	 * @param string $error_code  Lowercase `response_body.error_code`.
	 */
	private function classify_zohal_result_and_error_code(
		int $result_enum,
		int $http_code,
		string $error_code
	): string {
		if ( in_array( $error_code, self::INPUT_ERROR_CODES, true ) ) {
			return VerificationFailureCategory::INVALID_INPUT;
		}

		if ( in_array( $error_code, array( 'unauthorized', 'invalid_token', 'ip_not_allowed', 'forbidden' ), true ) ) {
			return VerificationFailureCategory::PROVIDER_AUTH_FAILED;
		}

		if ( in_array( $error_code, array( 'insufficient_credit', 'insufficient_balance', 'quota_exceeded', 'no_credit' ), true ) ) {
			return VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED;
		}

		if ( in_array( $error_code, array( 'rate_limit', 'rate_limited', 'too_many_requests' ), true ) ) {
			return VerificationFailureCategory::RATE_LIMITED;
		}

		if ( in_array( $error_code, array( 'service_unavailable', 'internal_error', 'service_not_found' ), true ) ) {
			return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
		}

		// Per OA-04: result=6 on HTTP 400 is invalid input; result=6 on HTTP 503/404 is service unavailable.
		if ( self::RESULT_INPUT_OR_DOWN === $result_enum ) {
			if ( 400 === $http_code || 422 === $http_code ) {
				return VerificationFailureCategory::INVALID_INPUT;
			}
			return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
		}

		if ( self::RESULT_INVALID_REQ === $result_enum ) {
			return ( 400 === $http_code || 422 === $http_code )
				? VerificationFailureCategory::INVALID_INPUT
				: VerificationFailureCategory::PROVIDER_UNAVAILABLE;
		}

		if ( self::RESULT_INTERNAL_ERR === $result_enum ) {
			return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
		}

		// Unknown error_code on result=1 or unexpected result enum fails closed to PROVIDER_UNAVAILABLE (never VERIFIED).
		if ( ! in_array( $result_enum, array( self::RESULT_SUCCESS, self::RESULT_INVALID_REQ, self::RESULT_INTERNAL_ERR, self::RESULT_INPUT_OR_DOWN ), true ) ) {
			return VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;
		}

		return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
	}

	/**
	 * Extract an optional provider reference from a Zohal response body if present.
	 *
	 * @param array<string,mixed> $body Decoded JSON object.
	 */
	private function extract_optional_body_reference( array $body ): ?string {
		foreach ( array( 'request_id', 'trace_id', 'reference_id', 'id' ) as $key ) {
			if ( isset( $body[ $key ] ) && ( is_string( $body[ $key ] ) || is_int( $body[ $key ] ) ) ) {
				$str = trim( (string) $body[ $key ] );
				if ( '' !== $str ) {
					return $str;
				}
			}
			if (
				isset( $body['response_body'] )
				&& is_array( $body['response_body'] )
				&& isset( $body['response_body'][ $key ] )
				&& ( is_string( $body['response_body'][ $key ] ) || is_int( $body['response_body'][ $key ] ) )
			) {
				$str = trim( (string) $body['response_body'][ $key ] );
				if ( '' !== $str ) {
					return $str;
				}
			}
		}
		return null;
	}
}
