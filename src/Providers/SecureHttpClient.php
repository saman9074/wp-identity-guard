<?php
/**
 * Hardened WordPress HTTP transport component for Iranian identity verification providers (`SecureHttpClient`).
 *
 * @package WPIG\Providers
 */

declare(strict_types=1);

namespace WPIG\Providers;

use SensitiveParameter;
use wpdb;
use WPIG\Audit\AuditService;
use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Verification\VerificationFailureCategory;

/**
 * Shared, provider-aware HTTPS transport wrapper over the official WordPress HTTP API (`wp_remote_post`)
 * with strict destination allowlisting, SSRF/DNS protection, redirect blocking, response size limits,
 * JSON Content-Type validation, and transaction-boundary enforcement (Phase P02-C — Section 4 & Section 8).
 *
 * Security Invariants:
 * - HTTPS required (`scheme === 'https'`, default port `443` only, no userinfo, no query string, no path traversal).
 * - Hardcoded provider destination allowlist (`s.api.ir` -> `/api/sw1/Shahkar`, `/api/sw1/ShahkarLite`, `/api/sw1/SmsOTP`;
 *   `service.zohal.io` -> `/api/v0/services/inquiry/shahkar`). Arbitrary user-supplied URLs or hosts are rejected.
 * - Pre-flight DNS/IP SSRF protection: Resolves the target hostname and verifies that every resolved IPv4/IPv6
 *   address is a public routable unicast IP (`FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE`), blocking
 *   loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local/cloud metadata (`169.254.169.254`, `fe80::/10`),
 *   and unique local IPv6 (`fc00::/7`).
 * - Disables HTTP redirects (`redirection = 0`) and rejects any `3xx` status or `Location` response header.
 * - Enforces bounded timeout (`1..15` seconds, default `8` seconds) and bounded response size (`limit_response_size = 65536` bytes).
 * - Requires a JSON `Content-Type` (`application/json`, `text/json`, or `application/*+json`) and parses strictly
 *   with `JSON_THROW_ON_ERROR`.
 * - Enforces that NO database transaction is active (`DatabaseTransactionManager::is_in_transaction() === false`)
 *   when making an outbound HTTP call.
 * - Wipes the serialized JSON request body and Bearer token header from memory immediately after dispatch.
 * - Never logs or exposes credentials, raw request bodies, or raw response bodies.
 */
final class SecureHttpClient {

	/**
	 * Default and maximum HTTP request timeout in seconds.
	 */
	public const DEFAULT_TIMEOUT_SECONDS = 8;
	public const MIN_TIMEOUT_SECONDS     = 1;
	public const MAX_TIMEOUT_SECONDS     = 15;

	/**
	 * Maximum allowed response body size in bytes (`64 KiB`).
	 */
	public const MAX_RESPONSE_BYTES = 65536;

	/**
	 * Maximum allowed JSON decode recursion depth.
	 */
	public const MAX_JSON_DEPTH = 16;

	/**
	 * Maximum allowed bounded retries for idempotent read/inquiry operations (`0..2`).
	 */
	public const MAX_ALLOWED_RETRIES = 2;

	/**
	 * Hardcoded destination allowlist: `host => list<exact_path>`.
	 *
	 * Derived strictly from verified OpenAPI contracts (`api-ir-v1.json` and `zohal-api-1.json`).
	 *
	 * @var array<string,list<string>>
	 */
	public const ALLOWED_DESTINATIONS = array(
		's.api.ir'         => array(
			'/api/sw1/Shahkar',
			'/api/sw1/ShahkarLite',
			'/api/sw1/SmsOTP',
		),
		'service.zohal.io' => array(
			'/api/v0/services/inquiry/shahkar',
		),
	);

	/**
	 * Transport callback (`fn(string $url, array $args): array|\WP_Error`).
	 *
	 * Defaults to WordPress `wp_remote_post()`.
	 *
	 * @var callable
	 */
	/**
	 * Whether the default WordPress `wp_remote_post` transport is active.
	 *
	 * @var bool
	 */
	private bool $using_default_wp_transport;

	/**
	 * HTTP POST transport callback.
	 *
	 * @var callable
	 */
	private $http_post_fn;

	/**
	 * DNS IP resolver callback (`fn(string $host): list<string>`) returning resolved IPv4/IPv6 literals for SSRF validation.
	 *
	 * @var callable
	 * @phpstan-var callable(string):list<string>
	 */
	private $dns_resolver_fn;

	/**
	 * Optional `wpdb` reference used to verify no database transaction is open during HTTP calls.
	 *
	 * @var wpdb|null
	 */
	private ?wpdb $wpdb;

	/**
	 * Configured request timeout in seconds (`1..15`).
	 *
	 * @var int
	 */
	private int $timeout_seconds;

	/**
	 * Optional sleep/backoff callback in milliseconds (`fn(int $ms): void`).
	 *
	 * @var callable
	 * @phpstan-var callable(int):void
	 */
	private $backoff_sleep_fn;

	/**
	 * Constructor.
	 *
	 * @param callable|null $http_post_fn     Optional `wp_remote_post` replacement for deterministic unit testing.
	 * @param callable|null $dns_resolver_fn  Optional DNS IP resolver override (`fn(string $host): list<string>`).
	 * @param wpdb|null     $wpdb             Optional `wpdb` connection to check for active transactions.
	 * @param int           $timeout_seconds  Request timeout in seconds (`1..15`, default `8`).
	 * @param callable|null $backoff_sleep_fn Optional sleep callback in milliseconds (`fn(int $ms): void`).
	 * @phpstan-param (callable(string):list<string>)|null $dns_resolver_fn
	 * @phpstan-param (callable(int):void)|null            $backoff_sleep_fn
	 */
	public function __construct(
		?callable $http_post_fn = null,
		?callable $dns_resolver_fn = null,
		?wpdb $wpdb = null,
		int $timeout_seconds = self::DEFAULT_TIMEOUT_SECONDS,
		?callable $backoff_sleep_fn = null
	) {
		$this->using_default_wp_transport = null === $http_post_fn;
		$this->http_post_fn               = $http_post_fn ?? static function ( string $url, array $args ): mixed {
			if ( function_exists( 'wp_remote_post' ) ) {
				return wp_remote_post( $url, $args );
			}
			return array(
				'transport_error' => 'wp_remote_post_unavailable',
			);
		};

		$this->dns_resolver_fn = $dns_resolver_fn ?? static function ( string $host ): array {
			$ips = array();
			if ( function_exists( 'dns_get_record' ) && defined( 'DNS_A' ) && defined( 'DNS_AAAA' ) ) {
				$records = @dns_get_record( $host, DNS_A | DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( is_array( $records ) ) {
					foreach ( $records as $record ) {
						if ( isset( $record['ip'] ) && is_string( $record['ip'] ) ) {
							$ips[] = $record['ip'];
						}
						if ( isset( $record['ipv6'] ) && is_string( $record['ipv6'] ) ) {
							$ips[] = $record['ipv6'];
						}
					}
				}
			}
			if ( array() === $ips && function_exists( 'gethostbynamel' ) ) {
				$ipv4_list = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( is_array( $ipv4_list ) ) {
					foreach ( $ipv4_list as $ip ) {
						$ips[] = $ip;
					}
				}
			}
			return $ips;
		};

		$this->wpdb             = $wpdb;
		$this->timeout_seconds  = max(
			self::MIN_TIMEOUT_SECONDS,
			min( self::MAX_TIMEOUT_SECONDS, $timeout_seconds )
		);
		$this->backoff_sleep_fn = $backoff_sleep_fn ?? static function ( int $ms ): void {
			if ( $ms > 0 ) {
				usleep( min( 500000, $ms * 1000 ) );
			}
		};
	}

	/**
	 * Execute a validated, allowlisted HTTPS `POST` JSON request with Bearer authentication.
	 *
	 * Retry Safety (Section 8):
	 * - When `$idempotent_retry_allowed === false` (e.g. non-idempotent SMS dispatch `SmsOTP`),
	 *   `$max_retries` is forced to `0` so the request is NEVER retried automatically.
	 * - When `$idempotent_retry_allowed === true` (e.g. Shahkar inquiry with an `X-Idempotency-Key` header),
	 *   at most `min(self::MAX_ALLOWED_RETRIES, $max_retries)` retries are attempted ONLY on transient
	 *   transport timeouts (`PROVIDER_TIMEOUT`) or HTTP 502/503/504 (`PROVIDER_UNAVAILABLE`).
	 * - Authentication failures (`401`/`403`), quota/credit failures (`402`), rate limits (`429`),
	 *   input errors (`400`/`422`), malformed responses, and business outcomes are NEVER retried.
	 *
	 * @param string              $url                      Full HTTPS endpoint URL.
	 * @param SensitiveValue      $bearer_token             Validated Bearer token wrapped in `SensitiveValue`.
	 * @param array<string,mixed> $json_payload             Request payload array to serialize as JSON.
	 * @param string              $correlation_id           Canonical UUID v4 correlation ID.
	 * @param string|null         $idempotency_key          Optional 64-char hex idempotency key header.
	 * @param bool                $idempotent_retry_allowed Whether bounded retry on timeout/503 is permitted.
	 * @param int                 $max_retries              Max retries if `$idempotent_retry_allowed` is true (`0..2`).
	 * @return HttpResponse Normalized, sanitized HTTP response DTO.
	 */
	public function post_json(
		string $url,
		#[SensitiveParameter] SensitiveValue $bearer_token,
		#[SensitiveParameter] array $json_payload,
		string $correlation_id,
		?string $idempotency_key = null,
		bool $idempotent_retry_allowed = false,
		int $max_retries = 0
	): HttpResponse {
		$start_hrtime = hrtime( true );

		// 1. Refuse to perform network I/O while a database transaction is open (Section 4 & Section 10 #24).
		if ( DatabaseTransactionManager::is_in_transaction( $this->wpdb ) ) {
			return new HttpResponse(
				false,
				null,
				null,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE,
				$this->elapsed_ms( $start_hrtime )
			);
		}

		// 2. Validate HTTPS URL, destination host/path allowlist, and DNS/IP SSRF rules.
		$validated_ips = $this->resolve_and_validate_destination_ips( $url );
		if ( array() === $validated_ips ) {
			return new HttpResponse(
				false,
				null,
				null,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE,
				$this->elapsed_ms( $start_hrtime )
			);
		}

		// 3. Validate Bearer token is not wiped or empty.
		if ( $bearer_token->is_wiped() ) {
			return new HttpResponse(
				false,
				null,
				null,
				VerificationFailureCategory::PROVIDER_AUTH_FAILED,
				$this->elapsed_ms( $start_hrtime )
			);
		}

		$raw_token = $bearer_token->reveal();
		if ( strlen( $raw_token ) < ProviderCredentialResolver::MIN_TOKEN_LENGTH ) {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $raw_token );
			}
			return new HttpResponse(
				false,
				null,
				null,
				VerificationFailureCategory::PROVIDER_AUTH_FAILED,
				$this->elapsed_ms( $start_hrtime )
			);
		}

		$json_body   = null;
		$auth_header = null;

		try {
			try {
				$json_body = json_encode( $json_payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
			} catch ( \JsonException ) {
				return new HttpResponse(
					false,
					null,
					null,
					VerificationFailureCategory::INVALID_INPUT,
					$this->elapsed_ms( $start_hrtime )
				);
			}

			$auth_header = 'Bearer ' . $raw_token;
			$headers     = array(
				'Authorization'    => $auth_header,
				'Content-Type'     => 'application/json; charset=utf-8',
				'Accept'           => 'application/json',
				'X-Correlation-Id' => $correlation_id,
			);

			if ( null !== $idempotency_key && 1 === preg_match( '/^[0-9a-f]{64}$/', $idempotency_key ) ) {
				$headers['X-Idempotency-Key'] = $idempotency_key;
			}

			$args = array(
				'method'              => 'POST',
				'timeout'             => $this->timeout_seconds,
				'redirection'         => 0,
				'httpversion'         => '1.1',
				'blocking'            => true,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => self::MAX_RESPONSE_BYTES,
				'headers'             => $headers,
				'body'                => $json_body,
			);

			$allowed_retries = $idempotent_retry_allowed
				? max( 0, min( self::MAX_ALLOWED_RETRIES, $max_retries ) )
				: 0;

			$attempt       = 0;
			$last_response = new HttpResponse(
				false,
				null,
				null,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE,
				$this->elapsed_ms( $start_hrtime )
			);

			while ( $attempt <= $allowed_retries ) {
				if ( $attempt > 0 ) {
					( $this->backoff_sleep_fn )( 50 * $attempt );
				}

				++$attempt;
				$attempt_start = hrtime( true );
				$raw_result    = $this->dispatch_with_pinned_dns( $url, $args, $validated_ips );
				$last_response = $this->parse_raw_wp_response( $raw_result, $this->elapsed_ms( $attempt_start ) );

				if ( ! $this->should_retry_response( $last_response, $idempotent_retry_allowed ) ) {
					break;
				}
			}

			return $last_response;
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $raw_token );
				if ( is_string( $auth_header ) ) {
					sodium_memzero( $auth_header );
				}
				if ( is_string( $json_body ) ) {
					sodium_memzero( $json_body );
				}
			}
		}
	}

	/**
	 * Verify that `$url` uses `https://` on default port 443, contains no credentials or query strings,
	 * matches an exact `(host, path)` entry in `ALLOWED_DESTINATIONS`, and resolves exclusively to
	 * public routable IP addresses (SSRF protection).
	 *
	 * @param string $url Candidate endpoint URL.
	 */
	public function is_allowed_and_safe_destination( string $url ): bool {
		return array() !== $this->resolve_and_validate_destination_ips( $url );
	}

	/**
	 * Validate an outbound URL and return its verified public routable IP addresses.
	 *
	 * @param string $url Candidate endpoint URL.
	 * @return list<string> Validated public IP addresses, or an empty list if unsafe/disallowed.
	 */
	private function resolve_and_validate_destination_ips( string $url ): array {
		$trimmed = trim( $url );
		if ( '' === $trimmed || strlen( $trimmed ) > 256 ) {
			return array();
		}

		$parts = parse_url( $trimmed ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url
		if ( ! is_array( $parts ) ) {
			return array();
		}

		// Must be strict https with host and path, and zero user, pass, query, fragment, or non-443 port.
		$scheme = isset( $parts['scheme'] ) ? strtolower( (string) $parts['scheme'] ) : '';
		$host   = isset( $parts['host'] ) ? strtolower( (string) $parts['host'] ) : '';
		$path   = isset( $parts['path'] ) ? (string) $parts['path'] : '';

		if (
			'https' !== $scheme
			|| '' === $host
			|| '' === $path
			|| isset( $parts['user'] )
			|| isset( $parts['pass'] )
			|| isset( $parts['query'] )
			|| isset( $parts['fragment'] )
			|| ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] )
		) {
			return array();
		}

		// Reject path traversal, double slashes, or encoded dots.
		if (
			str_contains( $path, '..' )
			|| str_contains( $path, '//' )
			|| str_contains( $path, '%' )
			|| str_contains( $path, '\\' )
		) {
			return array();
		}

		// Host and exact path must be in ALLOWED_DESTINATIONS.
		if (
			! isset( self::ALLOWED_DESTINATIONS[ $host ] )
			|| ! in_array( $path, self::ALLOWED_DESTINATIONS[ $host ], true )
		) {
			return array();
		}

		// Pre-flight DNS/IP SSRF check: every resolved IP for $host must be a public routable IP.
		$resolved_ips = ( $this->dns_resolver_fn )( $host );
		if ( array() === $resolved_ips ) {
			return array();
		}

		$validated = array();
		foreach ( $resolved_ips as $ip_literal ) {
			if ( ! self::is_public_routable_ip( $ip_literal ) ) {
				return array();
			}
			$validated[] = trim( $ip_literal );
		}

		return $validated;
	}

	/**
	 * Dispatch the HTTP POST request while pinning validated public IPs via CURLOPT_RESOLVE
	 * to prevent DNS rebinding between pre-flight DNS resolution and cURL connection.
	 *
	 * @param string               $url           Validated HTTPS endpoint URL.
	 * @param array<string, mixed> $args          WordPress HTTP API request arguments.
	 * @param string[]             $validated_ips Validated public IP addresses for the target host.
	 * @return mixed Raw response from `wp_remote_post` or injected test callback.
	 */
	private function dispatch_with_pinned_dns( string $url, array $args, array $validated_ips ): mixed {
		$host = strtolower( (string) parse_url( $url, PHP_URL_HOST ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url

		if (
			'' === $host
			|| array() === $validated_ips
		) {
			return array( 'transport_error' => 'dns_pinning_unavailable' );
		}

		if ( ! function_exists( 'add_action' ) || ! function_exists( 'remove_action' ) || ! defined( 'CURLOPT_RESOLVE' ) ) {
			if ( $this->using_default_wp_transport ) {
				return array( 'transport_error' => 'dns_pinning_unavailable' );
			}
			return ( $this->http_post_fn )( $url, $args );
		}

		$resolve_entries = array();
		foreach ( $validated_ips as $ip ) {
			$formatted_ip      = str_contains( $ip, ':' ) ? '[' . $ip . ']' : $ip;
			$resolve_entries[] = $host . ':443:' . $formatted_ip;
		}

		$pin_dns_callback = static function ( mixed $handle ) use ( $resolve_entries ): void {
			if ( ( is_resource( $handle ) || $handle instanceof \CurlHandle ) && function_exists( 'curl_setopt' ) ) {
				curl_setopt( $handle, CURLOPT_RESOLVE, $resolve_entries ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt
			}
		};

		add_action( 'http_api_curl', $pin_dns_callback, 10, 1 );
		try {
			return ( $this->http_post_fn )( $url, $args );
		} finally {
			remove_action( 'http_api_curl', $pin_dns_callback, 10 );
		}
	}

	/**
	 * Check whether an IPv4 or IPv6 literal is a public routable unicast address
	 * (not loopback, not RFC 1918 private, not link-local `169.254.0.0/16` / `fe80::/10`,
	 * not unique-local `fc00::/7`, and not reserved/multicast).
	 *
	 * @param string $ip_literal Candidate IPv4 or IPv6 literal.
	 */
	public static function is_public_routable_ip( string $ip_literal ): bool {
		$trimmed = trim( $ip_literal );
		if ( '' === $trimmed ) {
			return false;
		}

		$validated = filter_var(
			$trimmed,
			FILTER_VALIDATE_IP,
			FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
		);

		return false !== $validated;
	}

	/**
	 * Parse a raw `wp_remote_post` response array or `WP_Error` into a normalized `HttpResponse`.
	 *
	 * @param mixed $raw_result Raw return value from `$this->http_post_fn`.
	 * @param int   $latency_ms Measured attempt duration in milliseconds.
	 */
	private function parse_raw_wp_response( mixed $raw_result, int $latency_ms ): HttpResponse {
		// 1. Handle WP_Error or transport error arrays.
		if ( is_object( $raw_result ) && method_exists( $raw_result, 'get_error_code' ) ) {
			$err_code = strtolower( (string) $raw_result->get_error_code() );
			$err_msg  = method_exists( $raw_result, 'get_error_message' )
				? strtolower( (string) $raw_result->get_error_message() )
				: '';

			$category = $this->classify_transport_error( $err_code, $err_msg );
			return new HttpResponse( false, null, null, $category, $latency_ms );
		}

		if ( ! is_array( $raw_result ) || isset( $raw_result['transport_error'] ) ) {
			$err_str  = isset( $raw_result['transport_error'] ) && is_string( $raw_result['transport_error'] )
				? strtolower( $raw_result['transport_error'] )
				: '';
			$category = $this->classify_transport_error( $err_str, $err_str );
			return new HttpResponse( false, null, null, $category, $latency_ms );
		}

		// 2. Extract HTTP status code.
		$status_code = null;
		if ( isset( $raw_result['response'] ) && is_array( $raw_result['response'] ) && isset( $raw_result['response']['code'] ) ) {
			$code_val = (int) $raw_result['response']['code'];
			if ( $code_val >= 100 && $code_val <= 599 ) {
				$status_code = $code_val;
			}
		}

		if ( null === $status_code ) {
			return new HttpResponse(
				false,
				null,
				null,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$latency_ms
			);
		}

		// 3. Extract and normalize response headers.
		$headers = $this->normalize_headers( $raw_result['headers'] ?? array() );

		// 4. Reject redirects (any 3xx status or Location header) fail-closed.
		if ( ( $status_code >= 300 && $status_code <= 399 ) || isset( $headers['location'] ) ) {
			return new HttpResponse(
				false,
				$status_code,
				null,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$latency_ms
			);
		}

		$header_ref = $this->extract_safe_header_reference( $headers );

		// 5. Classify standard non-2xx HTTP status codes that do not require body inspection.
		if ( 401 === $status_code || 403 === $status_code ) {
			return new HttpResponse(
				false,
				$status_code,
				null,
				VerificationFailureCategory::PROVIDER_AUTH_FAILED,
				$latency_ms,
				$header_ref
			);
		}

		if ( 402 === $status_code ) {
			return new HttpResponse(
				false,
				$status_code,
				null,
				VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED,
				$latency_ms,
				$header_ref
			);
		}

		if ( 429 === $status_code ) {
			return new HttpResponse(
				false,
				$status_code,
				null,
				VerificationFailureCategory::RATE_LIMITED,
				$latency_ms,
				$header_ref
			);
		}

		if ( 408 === $status_code || 504 === $status_code ) {
			return new HttpResponse(
				false,
				$status_code,
				null,
				VerificationFailureCategory::PROVIDER_TIMEOUT,
				$latency_ms,
				$header_ref
			);
		}

		// 6. Validate response body size and Content-Type before JSON decoding.
		$body = isset( $raw_result['body'] ) && is_string( $raw_result['body'] )
			? $raw_result['body']
			: '';

		$content_length = isset( $headers['content-length'] ) && ctype_digit( trim( $headers['content-length'] ) )
			? (int) trim( $headers['content-length'] )
			: strlen( $body );

		if ( strlen( $body ) > self::MAX_RESPONSE_BYTES || $content_length >= self::MAX_RESPONSE_BYTES ) {
			return new HttpResponse(
				false,
				$status_code,
				null,
				VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
				$latency_ms,
				$header_ref
			);
		}

		$content_type = $headers['content-type'] ?? '';
		if ( ! $this->is_valid_json_content_type( $content_type ) ) {
			$fallback_cat = $status_code >= 500
				? VerificationFailureCategory::PROVIDER_UNAVAILABLE
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;
			return new HttpResponse(
				false,
				$status_code,
				null,
				$fallback_cat,
				$latency_ms,
				$header_ref
			);
		}

		if ( '' === trim( $body ) ) {
			$fallback_cat = $status_code >= 500
				? VerificationFailureCategory::PROVIDER_UNAVAILABLE
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;
			return new HttpResponse(
				false,
				$status_code,
				null,
				$fallback_cat,
				$latency_ms,
				$header_ref
			);
		}

		try {
			$decoded = json_decode( $body, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR );
		} catch ( \JsonException ) {
			$fallback_cat = $status_code >= 500
				? VerificationFailureCategory::PROVIDER_UNAVAILABLE
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;
			return new HttpResponse(
				false,
				$status_code,
				null,
				$fallback_cat,
				$latency_ms,
				$header_ref
			);
		}

		// Top-level JSON payload must be a JSON object (non-empty associative array, not a scalar or list).
		if ( ! is_array( $decoded ) || array() === $decoded || array_is_list( $decoded ) ) {
			$fallback_cat = $status_code >= 500
				? VerificationFailureCategory::PROVIDER_UNAVAILABLE
				: VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE;
			return new HttpResponse(
				false,
				$status_code,
				null,
				$fallback_cat,
				$latency_ms,
				$header_ref
			);
		}

		if ( $status_code >= 500 ) {
			return new HttpResponse(
				false,
				$status_code,
				$decoded,
				VerificationFailureCategory::PROVIDER_UNAVAILABLE,
				$latency_ms,
				$header_ref
			);
		}

		if ( $status_code >= 400 ) {
			$cat = ( 400 === $status_code || 422 === $status_code )
				? VerificationFailureCategory::INVALID_INPUT
				: VerificationFailureCategory::PROVIDER_UNAVAILABLE;
			return new HttpResponse(
				false,
				$status_code,
				$decoded,
				$cat,
				$latency_ms,
				$header_ref
			);
		}

		return new HttpResponse(
			true,
			$status_code,
			$decoded,
			VerificationFailureCategory::NONE,
			$latency_ms,
			$header_ref
		);
	}

	/**
	 * Determine whether a failed `HttpResponse` is eligible for a bounded idempotent retry.
	 *
	 * @param HttpResponse $response                 Parsed response from current attempt.
	 * @param bool         $idempotent_retry_allowed Whether the operation is idempotent.
	 */
	private function should_retry_response( HttpResponse $response, bool $idempotent_retry_allowed ): bool {
		if ( ! $idempotent_retry_allowed || $response->transport_ok ) {
			return false;
		}

		if ( VerificationFailureCategory::PROVIDER_TIMEOUT === $response->failure_category ) {
			return true;
		}

		if (
			VerificationFailureCategory::PROVIDER_UNAVAILABLE === $response->failure_category
			&& in_array( $response->http_status, array( 502, 503, 504 ), true )
		) {
			return true;
		}

		return false;
	}

	/**
	 * Classify a transport-level error code/message into `PROVIDER_TIMEOUT` vs `PROVIDER_UNAVAILABLE`.
	 *
	 * @param string $error_code    Lowercase error code.
	 * @param string $error_message Lowercase error message.
	 */
	private function classify_transport_error( string $error_code, string $error_message ): string {
		$combined = $error_code . ' ' . $error_message;
		if (
			str_contains( $combined, 'timed out' )
			|| str_contains( $combined, 'timeout' )
			|| str_contains( $combined, 'cURL error 28' )
			|| str_contains( $combined, 'curl error 28' )
			|| str_contains( $combined, 'operation_timedout' )
		) {
			return VerificationFailureCategory::PROVIDER_TIMEOUT;
		}

		return VerificationFailureCategory::PROVIDER_UNAVAILABLE;
	}

	/**
	 * Check whether a `Content-Type` header specifies JSON (`application/json`, `text/json`, or `application/*+json`).
	 *
	 * @param string $content_type Raw `Content-Type` header value.
	 */
	private function is_valid_json_content_type( string $content_type ): bool {
		$semi_pos = strpos( $content_type, ';' );
		$media    = false !== $semi_pos ? substr( $content_type, 0, $semi_pos ) : $content_type;
		$clean    = strtolower( trim( $media ) );

		if ( 'application/json' === $clean || 'text/json' === $clean ) {
			return true;
		}

		return 1 === preg_match( '/^application\/[a-z0-9.+-]+\+json$/', $clean );
	}

	/**
	 * Normalize response headers from an array or iterable (`Requests_Utility_CaseInsensitiveDictionary`) to lowercase keys.
	 *
	 * @param mixed $raw_headers Raw headers container from `wp_remote_post`.
	 * @return array<string,string>
	 */
	private function normalize_headers( mixed $raw_headers ): array {
		$normalized = array();
		if ( is_object( $raw_headers ) && method_exists( $raw_headers, 'getAll' ) ) {
			$raw_headers = $raw_headers->getAll();
		}

		if ( is_iterable( $raw_headers ) ) {
			foreach ( $raw_headers as $key => $val ) {
				$lower_key = strtolower( trim( (string) $key ) );
				if ( is_array( $val ) ) {
					$first                    = reset( $val );
					$normalized[ $lower_key ] = is_scalar( $first ) ? (string) $first : '';
				} elseif ( is_scalar( $val ) ) {
					$normalized[ $lower_key ] = (string) $val;
				}
			}
		}

		return $normalized;
	}

	/**
	 * Extract and sanitize an optional opaque provider request reference from standard response headers.
	 *
	 * If a header contains PII or violates `[A-Za-z0-9._:-]{1,128}`, it is silently dropped (`null`).
	 *
	 * @param array<string,string> $headers Normalized lowercase response headers.
	 */
	private function extract_safe_header_reference( array $headers ): ?string {
		foreach ( array( 'x-request-id', 'x-trace-id', 'x-correlation-id' ) as $header_name ) {
			if ( ! isset( $headers[ $header_name ] ) ) {
				continue;
			}
			$candidate = trim( $headers[ $header_name ] );
			if ( '' === $candidate || 1 !== preg_match( '/^[A-Za-z0-9._:-]{1,128}$/', $candidate ) ) {
				continue;
			}
			try {
				AuditService::assert_no_sensitive_string( $candidate );
				return $candidate;
			} catch ( ValidationException ) {
				continue;
			}
		}

		return null;
	}

	/**
	 * Compute elapsed time in milliseconds from a `hrtime(true)` start marker.
	 *
	 * @param int|float $start_ns Start nanoseconds.
	 */
	private function elapsed_ms( int|float $start_ns ): int {
		$diff_ns = hrtime( true ) - $start_ns;
		return max( 0, (int) round( $diff_ns / 1_000_000 ) );
	}
}
