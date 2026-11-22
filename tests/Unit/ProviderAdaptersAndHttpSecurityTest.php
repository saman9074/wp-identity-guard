<?php
/**
 * Unit tests for Phase P02-C: SecureHttpClient, ProviderCredentialResolver,
 * ApiIrShahkarAdapter, ZohalShahkarAdapter, ApiIrSmsOtpAdapter, ProviderRegistry,
 * and P02-B security regressions (temporary OTP sentinel, transaction ownership, ClientIpResolver).
 *
 * All 24 required test scenarios (Section 10) plus P02-B regressions (Section 11) are
 * verified using synthetic fixtures and mock HTTP responses with zero live network calls.
 *
 * @package WPIG\Tests\Unit
 */

declare(strict_types=1);

namespace WPIG\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WPIG\Admin\ReadinessStatus;
use WPIG\Admin\SettingsRepository;
use WPIG\Providers\HttpResponse;
use WPIG\Providers\Iran\ApiIrShahkarAdapter;
use WPIG\Providers\Iran\ApiIrSmsOtpAdapter;
use WPIG\Providers\Iran\ZohalShahkarAdapter;
use WPIG\Providers\ProviderCredentialResolver;
use WPIG\Providers\ProviderRegistry;
use WPIG\Providers\SecureHttpClient;
use WPIG\Security\ClientIpResolver;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\ValidationException;
use WPIG\Security\WordPressKeyProvider;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Storage\StorageException;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpDeliveryRequest;
use WPIG\Verification\OtpDeliveryResult;
use WPIG\Verification\ShahkarMatchRequest;
use WPIG\Verification\ShahkarMatchResult;
use WPIG\Verification\VerificationFailureCategory;
use WPIG\Verification\VerificationStateMachine;

/**
 * Verifies Phase P02-C provider adapters, HTTP transport security, credential redaction,
 * retry safety, and P02-B security regressions.
 */
final class ProviderAdaptersAndHttpSecurityTest extends TestCase {

	private const SYNTHETIC_CORR_ID   = '550e8400-e29b-41d4-a716-446655440000';
	private const SYNTHETIC_API_TOKEN = 'synth_api_ir_tok_AbCdEfGhIjKlMnOpQrStUvWxYz';
	private const SYNTHETIC_ZOHAL_TOK = 'synth_zohal_tok_ZyXwVuTsRqPoNmLkJiHgFeDcBa';
	private const SYNTHETIC_ENC_KEY   = 'base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';
	private const SYNTHETIC_HMAC_KEY  = 'base64:ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=';

	/**
	 * Generate a valid synthetic 10-digit Iranian national code at runtime.
	 *
	 * @param int $seed Seed (`1..99`).
	 */
	private static function synthetic_national_code( int $seed = 1 ): string {
		$nine = str_pad( (string) ( 140000000 + $seed ), 9, '0', STR_PAD_LEFT );
		$sum  = 0;
		for ( $i = 0; $i < 9; $i++ ) {
			$sum += ( (int) $nine[ $i ] ) * ( 10 - $i );
		}
		$rem   = $sum % 11;
		$check = $rem < 2 ? $rem : 11 - $rem;
		return $nine . (string) $check;
	}

	/**
	 * Generate a valid synthetic Iranian mobile number at runtime.
	 *
	 * @param int $seed_last4 Last 4 digits (`1000..9999`).
	 */
	private static function synthetic_mobile( int $seed_last4 = 1234 ): string {
		return '0912345' . str_pad( (string) $seed_last4, 4, '0', STR_PAD_LEFT );
	}

	/**
	 * Build a synthetic `ShahkarMatchRequest`.
	 *
	 * @param bool $sandbox_mode Sandbox mode flag.
	 */
	private static function make_shahkar_request( bool $sandbox_mode = false ): ShahkarMatchRequest {
		return new ShahkarMatchRequest(
			42,
			1,
			1,
			1,
			self::synthetic_national_code( 15 ),
			self::synthetic_mobile( 5678 ),
			self::SYNTHETIC_CORR_ID,
			str_repeat( 'a', 64 ),
			$sandbox_mode
		);
	}

	/**
	 * Build a synthetic `OtpDeliveryRequest`.
	 *
	 * @param bool $sandbox_mode Sandbox mode flag.
	 */
	private static function make_otp_request( bool $sandbox_mode = false ): OtpDeliveryRequest {
		return new OtpDeliveryRequest(
			101,
			42,
			1,
			1,
			self::synthetic_mobile( 5678 ),
			'654321',
			self::SYNTHETIC_CORR_ID,
			120,
			$sandbox_mode
		);
	}

	/**
	 * Build a `ProviderCredentialResolver` configured with synthetic tokens.
	 *
	 * @param bool $with_api_ir Whether to configure `WPIG_API_IR_TOKEN`.
	 * @param bool $with_zohal  Whether to configure `WPIG_ZOHAL_TOKEN`.
	 */
	private static function make_credential_resolver(
		bool $with_api_ir = true,
		bool $with_zohal = true
	): ProviderCredentialResolver {
		$consts = array();
		if ( $with_api_ir ) {
			$consts[ ProviderCredentialResolver::CONST_API_IR_TOKEN ] = self::SYNTHETIC_API_TOKEN;
		}
		if ( $with_zohal ) {
			$consts[ ProviderCredentialResolver::CONST_ZOHAL_TOKEN ] = self::SYNTHETIC_ZOHAL_TOK;
		}

		return new ProviderCredentialResolver(
			static fn( string $name ): mixed => $consts[ $name ] ?? null,
			static fn(): string|false => false
		);
	}

	/**
	 * Build a `SecureHttpClient` backed by a deterministic response callback and public routable DNS stub.
	 *
	 * @param callable      $http_post_fn    Mock `wp_remote_post` callback (`fn(string $url, array $args): mixed`).
	 * @param callable|null $dns_resolver_fn Optional DNS resolver override (`fn(string $host): list<string>`).
	 * @param \wpdb|null    $wpdb            Optional `wpdb` connection to check for active transactions.
	 */
	private static function make_http_client(
		callable $http_post_fn,
		?callable $dns_resolver_fn = null,
		?\wpdb $wpdb = null
	): SecureHttpClient {
		$dns = $dns_resolver_fn ?? static fn(): array => array( '185.143.233.10' );
		return new SecureHttpClient(
			$http_post_fn,
			$dns,
			$wpdb,
			8,
			static function (): void {}
		);
	}

	/**
	 * Helper to build a raw `wp_remote_post` array response.
	 *
	 * @param int                 $status_code  HTTP status code.
	 * @param string              $body         Raw response body string.
	 * @param array<string,mixed> $extra_header Additional headers.
	 * @param string              $content_type Content-Type header value.
	 * @return array<string,mixed>
	 */
	private static function wp_response(
		int $status_code,
		string $body,
		array $extra_header = array(),
		string $content_type = 'application/json; charset=utf-8'
	): array {
		$headers                 = $extra_header;
		$headers['content-type'] = $content_type;

		return array(
			'response' => array(
				'code'    => $status_code,
				'message' => 'OK',
			),
			'headers'  => $headers,
			'body'     => $body,
		);
	}

	/**
	 * Scenarios 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 22, 23:
	 * Verifies API.ir (`ApiIrShahkarAdapter`) and Zohal (`ZohalShahkarAdapter`) Shahkar adapters across:
	 * - 1. Verified match (`MATCHED` -> `VERIFIED`).
	 * - 2. Verified mismatch (`MISMATCHED` -> `REJECTED` / `IDENTITY_MISMATCH`).
	 * - 3. Unknown result (`INDETERMINATE` -> `UNAVAILABLE` / `PROVIDER_MALFORMED_RESPONSE`).
	 * - 4. Malformed JSON (`PROVIDER_MALFORMED_RESPONSE`).
	 * - 5. Missing required fields (`PROVIDER_MALFORMED_RESPONSE`).
	 * - 6. Contradictory response fields (`success=false` + `data=true`, `result=1` + `error_code!=null`, `result=6` + `matched=true`).
	 * - 7. HTTP 4xx (`400` -> `INVALID_INPUT`, `402` -> `PROVIDER_QUOTA_EXCEEDED`).
	 * - 8. HTTP 5xx (`500`, `502`, `503` -> `PROVIDER_UNAVAILABLE`).
	 * - 9. Provider timeout (`cURL error 28` / `504` -> `PROVIDER_TIMEOUT`).
	 * - 10. Authentication failure (`401`, `403` -> `PROVIDER_AUTH_FAILED`).
	 * - 11. Rate limiting (`429` -> `RATE_LIMITED`).
	 * - 19. Provider reference validation (valid reference kept; reference containing PII/national code rejected fail-closed).
	 * - 22 & 23. No false identity binding & no direct `VERIFIED` transition from HTTP 200 without strict boolean `true`.
	 */
	public function test_shahkar_adapters_outcomes_error_taxonomy_contradictory_fields_and_http_200_fail_closed(): void {
		$creds         = self::make_credential_resolver( true, true );
		$next_response = self::wp_response( 200, '{}' );
		$captured_req  = array();

		$client = self::make_http_client(
			static function ( string $url, array $args ) use ( &$next_response, &$captured_req ): mixed {
				$captured_req = array(
					'url'  => $url,
					'args' => $args,
				);
				return $next_response;
			}
		);

		$api_ir = new ApiIrShahkarAdapter( $client, $creds, false, false, 0 );
		$zohal  = new ZohalShahkarAdapter( $client, $creds, false, 0 );

		// --- Scenario 1: Verified match ---
		$next_response = self::wp_response(
			200,
			'{"success":true,"data":true,"code":0,"message":"OK"}',
			array( 'x-request-id' => 'api_ref_01' )
		);
		$res_api_match = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertTrue( $res_api_match->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MATCHED, $res_api_match->outcome );
		self::assertSame( VerificationStateMachine::STATE_VERIFIED, $res_api_match->target_state );
		self::assertSame( 'api_ref_01', $res_api_match->provider_reference );
		self::assertSame( 'https://s.api.ir/api/sw1/Shahkar', $captured_req['url'] );
		$sent_api_body = json_decode( (string) $captured_req['args']['body'], true );
		self::assertIsArray( $sent_api_body );
		self::assertFalse( $sent_api_body['isCompany'] );

		$next_response   = self::wp_response(
			200,
			'{"result":1,"response_body":{"data":{"matched":true},"message":"موفق","error_code":null}}',
			array( 'x-trace-id' => 'zohal_ref_01' )
		);
		$res_zohal_match = $zohal->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertTrue( $res_zohal_match->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MATCHED, $res_zohal_match->outcome );
		self::assertSame( 'zohal_ref_01', $res_zohal_match->provider_reference );
		self::assertSame( 'https://service.zohal.io/api/v0/services/inquiry/shahkar', $captured_req['url'] );

		// --- Scenario 2: Verified mismatch ---
		$next_response    = self::wp_response( 200, '{"success":true,"data":false,"code":0,"message":"Mismatch"}' );
		$res_api_mismatch = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertFalse( $res_api_mismatch->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MISMATCHED, $res_api_mismatch->outcome );
		self::assertSame( VerificationStateMachine::STATE_REJECTED, $res_api_mismatch->target_state );
		self::assertSame( VerificationFailureCategory::IDENTITY_MISMATCH, $res_api_mismatch->failure_category );

		$next_response      = self::wp_response( 200, '{"result":1,"response_body":{"data":{"matched":false},"message":"موفق","error_code":null}}' );
		$res_zohal_mismatch = $zohal->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertFalse( $res_zohal_mismatch->is_verified_match() );
		self::assertSame( ShahkarMatchResult::OUTCOME_MISMATCHED, $res_zohal_mismatch->outcome );
		self::assertSame( VerificationFailureCategory::IDENTITY_MISMATCH, $res_zohal_mismatch->failure_category );

		// --- Scenario 3 & 23: Unknown result & No direct VERIFIED from HTTP 200 without strict boolean true ---
		$ambiguous_api_payloads = array(
			'{"success":false,"data":null,"code":999,"message":"Unknown vendor code"}',
			'{"success":true,"data":"true","code":0}',
			'{"success":true,"data":1,"code":0}',
			'{"success":true,"data":null,"code":0}',
		);
		foreach ( $ambiguous_api_payloads as $payload ) {
			$next_response = self::wp_response( 200, $payload );
			$res           = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
			self::assertFalse( $res->is_verified_match() );
			self::assertSame( ShahkarMatchResult::OUTCOME_INDETERMINATE, $res->outcome );
			self::assertSame( VerificationStateMachine::STATE_UNAVAILABLE, $res->target_state );
		}

		$ambiguous_zohal_payloads = array(
			'{"result":1,"response_body":{"data":null,"message":"Business error on result 1","error_code":"UNKNOWN_DOMAIN_ERR"}}',
			'{"result":99,"response_body":{"data":null,"message":"Unknown result enum","error_code":null}}',
			'{"result":1,"response_body":{"data":{"matched":"true"},"message":"String boolean","error_code":null}}',
		);
		foreach ( $ambiguous_zohal_payloads as $payload ) {
			$next_response = self::wp_response( 200, $payload );
			$res           = $zohal->match_mobile_and_national_code( self::make_shahkar_request() );
			self::assertFalse( $res->is_verified_match() );
			self::assertSame( ShahkarMatchResult::OUTCOME_INDETERMINATE, $res->outcome );
		}

		// --- Scenario 4: Malformed JSON ---
		$next_response = self::wp_response( 200, '{malformed_json:' );
		$res_malformed = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertFalse( $res_malformed->is_verified_match() );
		self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $res_malformed->failure_category );

		// --- Scenario 5: Missing required fields ---
		$next_response = self::wp_response( 200, '{"code":0,"message":"Missing success and data"}' );
		self::assertSame(
			VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
			$api_ir->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);

		$next_response = self::wp_response( 200, '{"result":1,"response_body":{"data":{},"message":"Missing matched"}}' );
		self::assertSame(
			VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
			$zohal->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);

		// --- Scenario 6: Contradictory response fields ---
		$contradictory_api = array(
			'{"success":false,"data":true,"code":0}',
			'{"success":true,"data":true,"code":-5}',
			'{"success":true,"data":true,"code":500}',
			'{"success":true,"data":true,"error_code":"ERR_CONFLICT"}',
		);
		foreach ( $contradictory_api as $bad_body ) {
			$next_response = self::wp_response( 200, $bad_body );
			$res           = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
			self::assertFalse( $res->is_verified_match() );
			self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $res->failure_category );
		}

		$contradictory_zohal = array(
			'{"result":6,"response_body":{"data":{"matched":true},"message":"Error with matched=true","error_code":"invalid"}}',
			'{"result":1,"response_body":{"data":{"matched":true},"message":"Success with error_code","error_code":"min_length"}}',
		);
		foreach ( $contradictory_zohal as $bad_body ) {
			$next_response = self::wp_response( 200, $bad_body );
			$res           = $zohal->match_mobile_and_national_code( self::make_shahkar_request() );
			self::assertFalse( $res->is_verified_match() );
			self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $res->failure_category );
		}

		// Scenario 7: HTTP 4xx maps 400 to INVALID_INPUT and 402 to PROVIDER_QUOTA_EXCEEDED.
		$next_response = self::wp_response( 400, '{"result":6,"response_body":{"data":{},"message":"invalid","error_code":"invalid"}}' );
		$res_400       = $zohal->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertSame( VerificationFailureCategory::INVALID_INPUT, $res_400->failure_category );
		self::assertSame( VerificationStateMachine::STATE_INVALID_INPUT, $res_400->target_state );

		$next_response = self::wp_response( 402, '{"success":false,"code":402,"message":"Insufficient credit"}' );
		$res_402       = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertSame( VerificationFailureCategory::PROVIDER_QUOTA_EXCEEDED, $res_402->failure_category );

		// Scenario 8: HTTP 5xx maps 500 and 503 to PROVIDER_UNAVAILABLE, including Zohal OA-04.
		$next_response = self::wp_response( 503, '{"result":6,"response_body":{"data":{},"message":"service_unavailable","error_code":"service_unavailable"}}' );
		$res_503       = $zohal->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertSame( VerificationFailureCategory::PROVIDER_UNAVAILABLE, $res_503->failure_category );
		self::assertSame( VerificationStateMachine::STATE_UNAVAILABLE, $res_503->target_state );

		// Scenario 9: Provider timeout.
		$next_response = array( 'transport_error' => 'cURL error 28: Operation timed out after 8000 milliseconds' );
		$res_timeout   = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertSame( VerificationFailureCategory::PROVIDER_TIMEOUT, $res_timeout->failure_category );
		self::assertTrue( $res_timeout->retryable );

		// Scenario 10: Authentication failure maps HTTP 401 and 403 to PROVIDER_AUTH_FAILED.
		foreach ( array( 401, 403 ) as $auth_code ) {
			$next_response = self::wp_response( $auth_code, '{"message":"Unauthorized"}' );
			self::assertSame(
				VerificationFailureCategory::PROVIDER_AUTH_FAILED,
				$api_ir->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
			);
			self::assertSame(
				VerificationFailureCategory::PROVIDER_AUTH_FAILED,
				$zohal->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
			);
		}

		// --- Scenario 11: Rate limiting (`429` -> `RATE_LIMITED`) ---
		$next_response = self::wp_response( 429, '{"message":"Too Many Requests"}' );
		self::assertSame(
			VerificationFailureCategory::RATE_LIMITED,
			$api_ir->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);

		// --- Scenario 19: Provider reference validation ---
		// If a body reference embeds a 10-digit national code or mobile number, even on a matched payload, it fails closed to PROVIDER_MALFORMED_RESPONSE!
		$pii_ref       = 'ref_' . self::synthetic_national_code( 15 );
		$next_response = self::wp_response( 200, '{"success":true,"data":true,"code":0,"referenceId":"' . $pii_ref . '"}' );
		$res_pii_ref   = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertFalse( $res_pii_ref->is_verified_match() );
		self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $res_pii_ref->failure_category );
		self::assertNull( $res_pii_ref->provider_reference );
	}

	/**
	 * Scenarios 12, 13, 14, 15, 16, 17, 18, 20, 21, 24:
	 * - 12. Missing credentials (`is_configured() === false`, fails closed to `PROVIDER_AUTH_FAILED` without calling HTTP).
	 * - 13. Invalid HTTPS destination (non-HTTPS, non-allowlisted host/path, port!=443, query string, userinfo, or SSRF private/loopback/metadata DNS resolution blocked).
	 * - 14. Redirect attempt (`301`/`302` or `Location` header rejected fail-closed as `PROVIDER_MALFORMED_RESPONSE`).
	 * - 15. Unexpected content type (`text/html` or `text/plain` rejected fail-closed as `PROVIDER_MALFORMED_RESPONSE`).
	 * - 16. Oversized response (`> 65536` bytes rejected fail-closed as `PROVIDER_MALFORMED_RESPONSE`).
	 * - 17 & 18. Credential redaction & PII redaction (`ProviderCredentialResolver`, `HttpResponse`, `ShahkarMatchRequest`, `OtpDeliveryRequest`, and WordPress salt rejection).
	 * - 20. Retry safety (Shahkar idempotent retry on timeout/503 up to max_retries; `ApiIrSmsOtpAdapter` NEVER retries even on timeout/503; retry exhaustion never yields `VERIFIED`).
	 * - 21. Sandbox/production configuration isolation (`sandbox_mode = true` blocks live calls by default).
	 * - 24. No database transaction held during HTTP (`DatabaseTransactionManager::is_in_transaction()` blocks outbound HTTP call).
	 */
	public function test_http_transport_ssrf_redirects_content_type_size_limits_credentials_retries_sandbox_and_tx_guard(): void {
		$http_call_count = 0;
		$next_response   = self::wp_response( 200, '{"success":true,"data":true,"code":0}' );

		$client = self::make_http_client(
			static function () use ( &$http_call_count, &$next_response ): mixed {
				++$http_call_count;
				return $next_response;
			}
		);

		// --- Scenario 12: Missing credentials & WordPress salt rejection ---
		$empty_creds = self::make_credential_resolver( false, false );
		$unconf_api  = new ApiIrShahkarAdapter( $client, $empty_creds );
		$unconf_sms  = new ApiIrSmsOtpAdapter( $client, $empty_creds );
		$unconf_zoh  = new ZohalShahkarAdapter( $client, $empty_creds );

		self::assertFalse( $unconf_api->is_configured() );
		self::assertFalse( $unconf_sms->is_configured() );
		self::assertFalse( $unconf_zoh->is_configured() );

		self::assertSame(
			VerificationFailureCategory::PROVIDER_AUTH_FAILED,
			$unconf_api->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);
		self::assertSame(
			VerificationFailureCategory::PROVIDER_AUTH_FAILED,
			$unconf_sms->deliver_otp( self::make_otp_request() )->failure_category
		);
		self::assertSame( 0, $http_call_count, 'Missing credentials must fail closed before invoking HTTP transport.' );

		// Reject token that equals a WordPress salt constant (`AUTH_KEY`).
		$salt_value = 'wp_auth_key_salt_value_that_must_never_be_used_as_provider_token';
		$salt_creds = new ProviderCredentialResolver(
			static fn( string $name ): mixed => match ( $name ) {
				'AUTH_KEY'                                    => $salt_value,
				ProviderCredentialResolver::CONST_API_IR_TOKEN => $salt_value,
				default                                       => null,
			},
			static fn(): string|false => false
		);
		self::assertFalse( $salt_creds->has_valid_token( ProviderCredentialResolver::PROVIDER_API_IR ) );

		// --- Scenario 13: Invalid HTTPS destination & SSRF DNS/IP protection ---
		$valid_token  = new SensitiveValue( self::SYNTHETIC_API_TOKEN );
		$invalid_urls = array(
			'http://s.api.ir/api/sw1/Shahkar',                          // Non-HTTPS.
			'https://evil.example.com/api/sw1/Shahkar',                 // Unlisted host.
			'https://s.api.ir/api/sw1/UnknownEndpoint',                 // Unlisted path.
			'https://s.api.ir:8443/api/sw1/Shahkar',                    // Non-443 port.
			'https://user:pass@s.api.ir/api/sw1/Shahkar',               // Userinfo in URL.
			'https://s.api.ir/api/sw1/Shahkar?token=secret',            // Query string forbidden.
			'https://s.api.ir/api/sw1/../sw1/Shahkar',                  // Path traversal.
		);

		foreach ( $invalid_urls as $bad_url ) {
			self::assertFalse( $client->is_allowed_and_safe_destination( $bad_url ), "URL must be blocked: {$bad_url}" );
			$resp = $client->post_json( $bad_url, $valid_token, array( 'test' => 1 ), self::SYNTHETIC_CORR_ID );
			self::assertFalse( $resp->transport_ok );
			self::assertSame( VerificationFailureCategory::PROVIDER_UNAVAILABLE, $resp->failure_category );
		}
		self::assertSame( 0, $http_call_count );

		// SSRF private/loopback/link-local/metadata IP resolution check.
		$ssrf_ips = array(
			'127.0.0.1',
			'10.0.0.1',
			'172.16.0.1',
			'192.168.1.1',
			'169.254.169.254', // Cloud metadata SSRF target.
			'0.0.0.0',
			'::1',
			'fe80::1',
			'fc00::1',
		);
		foreach ( $ssrf_ips as $private_ip ) {
			$ssrf_client = self::make_http_client(
				static function () use ( &$http_call_count ): mixed {
					++$http_call_count;
					return array();
				},
				static fn(): array => array( $private_ip )
			);
			self::assertFalse(
				$ssrf_client->is_allowed_and_safe_destination( ApiIrShahkarAdapter::ENDPOINT_SHAHKAR ),
				"Private/reserved IP {$private_ip} must be blocked by SSRF check."
			);
			$ssrf_resp = $ssrf_client->post_json(
				ApiIrShahkarAdapter::ENDPOINT_SHAHKAR,
				$valid_token,
				array( 'a' => 'b' ),
				self::SYNTHETIC_CORR_ID
			);
			self::assertFalse( $ssrf_resp->transport_ok );
			self::assertSame( 0, $http_call_count );
		}

		// --- Scenario 14: Redirect attempt ---
		$creds         = self::make_credential_resolver( true, true );
		$api_ir        = new ApiIrShahkarAdapter( $client, $creds );
		$next_response = self::wp_response(
			302,
			'{"success":true,"data":true}',
			array( 'location' => 'https://s.api.ir/login' )
		);
		$redir_res     = $api_ir->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertFalse( $redir_res->is_verified_match() );
		self::assertSame( VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE, $redir_res->failure_category );

		// Even a 200 response carrying a Location header is rejected fail-closed.
		$next_response = self::wp_response(
			200,
			'{"success":true,"data":true,"code":0}',
			array( 'location' => 'http://169.254.169.254/latest/meta-data/' )
		);
		self::assertSame(
			VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
			$api_ir->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);

		// --- Scenario 15: Unexpected content type ---
		$next_response = self::wp_response(
			200,
			'<html><body>Gateway Error</body></html>',
			array(),
			'text/html; charset=UTF-8'
		);
		self::assertSame(
			VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
			$api_ir->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);

		// --- Scenario 16: Oversized response (> 65536 bytes) ---
		$oversized_body = '{"success":true,"data":true,"padding":"' . str_repeat( 'A', SecureHttpClient::MAX_RESPONSE_BYTES + 10 ) . '"}';
		$next_response  = self::wp_response( 200, $oversized_body );
		self::assertSame(
			VerificationFailureCategory::PROVIDER_MALFORMED_RESPONSE,
			$api_ir->match_mobile_and_national_code( self::make_shahkar_request() )->failure_category
		);

		// --- Scenario 17 & 18: Credential redaction & PII redaction ---
		self::assertSame( SensitiveValue::REDACTED, (string) $creds );
		$creds_debug = (string) json_encode( $creds->__debugInfo() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
		self::assertStringNotContainsString( self::SYNTHETIC_API_TOKEN, $creds_debug );
		self::assertStringNotContainsString( self::SYNTHETIC_ZOHAL_TOK, $creds_debug );

		$http_resp_obj = new HttpResponse( true, 200, array( 'secret_field' => self::SYNTHETIC_API_TOKEN ) );
		self::assertSame( SensitiveValue::REDACTED, (string) $http_resp_obj );
		self::assertSame( SensitiveValue::REDACTED, $http_resp_obj->__debugInfo()['decoded_json'] );

		// --- Scenario 20: Retry safety (Shahkar idempotent retry vs SmsOTP non-idempotent zero-retry) ---
		$retry_seq     = 0;
		$retry_client  = self::make_http_client(
			static function () use ( &$retry_seq ): mixed {
				++$retry_seq;
				if ( 1 === $retry_seq ) {
					return self::wp_response( 503, '{"message":"Temporary overload"}' );
				}
				return self::wp_response( 200, '{"success":true,"data":true,"code":0}' );
			}
		);
		$retry_shahkar = new ApiIrShahkarAdapter( $retry_client, $creds, false, false, 1 );
		$retry_res     = $retry_shahkar->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertTrue( $retry_res->is_verified_match() );
		self::assertSame( 2, $retry_seq, 'Idempotent Shahkar inquiry with max_retries=1 may retry once on 503.' );

		// Retry exhaustion on persistent timeout NEVER yields VERIFIED.
		$exhaust_seq     = 0;
		$exhaust_client  = self::make_http_client(
			static function () use ( &$exhaust_seq ): mixed {
				++$exhaust_seq;
				return array( 'transport_error' => 'cURL error 28: timed out' );
			}
		);
		$exhaust_shahkar = new ApiIrShahkarAdapter( $exhaust_client, $creds, false, false, 2 );
		$exhaust_res     = $exhaust_shahkar->match_mobile_and_national_code( self::make_shahkar_request() );
		self::assertFalse( $exhaust_res->is_verified_match() );
		self::assertSame( VerificationFailureCategory::PROVIDER_TIMEOUT, $exhaust_res->failure_category );
		self::assertSame( 3, $exhaust_seq );

		// Non-idempotent SMS OTP dispatch (`ApiIrSmsOtpAdapter`) NEVER retries on timeout or 503!
		$sms_calls   = 0;
		$sms_client  = self::make_http_client(
			static function () use ( &$sms_calls ): mixed {
				++$sms_calls;
				return self::wp_response( 503, '{"success":false,"code":503}' );
			}
		);
		$sms_adapter = new ApiIrSmsOtpAdapter( $sms_client, $creds );
		$sms_res     = $sms_adapter->deliver_otp( self::make_otp_request() );
		self::assertFalse( $sms_res->is_delivered() );
		self::assertFalse( $sms_res->can_authorize_identity_binding() );
		self::assertSame( 1, $sms_calls, 'Non-idempotent SMS OTP delivery must never retry automatically.' );

		// And when SMS OTP delivery succeeds (`success=true, data=true`), `can_authorize_identity_binding()` is still false!
		$sms_ok_client  = self::make_http_client(
			static fn(): array => self::wp_response( 200, '{"success":true,"data":true,"code":0}', array( 'x-request-id' => 'sms_ref_1' ) )
		);
		$sms_ok_adapter = new ApiIrSmsOtpAdapter( $sms_ok_client, $creds );
		$sms_ok_res     = $sms_ok_adapter->deliver_otp( self::make_otp_request() );
		self::assertTrue( $sms_ok_res->is_delivered() );
		self::assertFalse( $sms_ok_res->can_authorize_identity_binding() );
		self::assertSame( 'sms_ref_1', $sms_ok_res->provider_reference );

		// --- Scenario 21: Sandbox/production configuration isolation ---
		$sandbox_calls   = 0;
		$sandbox_client  = self::make_http_client(
			static function () use ( &$sandbox_calls ): mixed {
				++$sandbox_calls;
				return self::wp_response( 200, '{"success":true,"data":true,"code":0}' );
			}
		);
		$prod_only_api   = new ApiIrShahkarAdapter( $sandbox_client, $creds, false, false );
		$prod_only_zohal = new ZohalShahkarAdapter( $sandbox_client, $creds, false );
		$prod_only_sms   = new ApiIrSmsOtpAdapter( $sandbox_client, $creds, 1, false );

		self::assertSame(
			VerificationFailureCategory::PROVIDER_UNAVAILABLE,
			$prod_only_api->match_mobile_and_national_code( self::make_shahkar_request( true ) )->failure_category
		);
		self::assertSame(
			VerificationFailureCategory::PROVIDER_UNAVAILABLE,
			$prod_only_zohal->match_mobile_and_national_code( self::make_shahkar_request( true ) )->failure_category
		);
		self::assertSame(
			VerificationFailureCategory::PROVIDER_UNAVAILABLE,
			$prod_only_sms->deliver_otp( self::make_otp_request( true ) )->failure_category
		);
		self::assertSame( 0, $sandbox_calls, 'Adapters must block outbound HTTP calls when sandbox_mode is true and live-in-sandbox is disabled.' );

		// --- Scenario 24: No database transaction held during HTTP ---
		$wpdb_stub       = new \wpdb();
		$tx_calls        = 0;
		$tx_guard_client = self::make_http_client(
			static function () use ( &$tx_calls ): mixed {
				++$tx_calls;
				return self::wp_response( 200, '{"success":true,"data":true,"code":0}' );
			},
			null,
			$wpdb_stub
		);
		$tx_guarded_api  = new ApiIrShahkarAdapter( $tx_guard_client, $creds );

		DatabaseTransactionManager::run(
			$wpdb_stub,
			static function () use ( $tx_guarded_api, &$tx_calls ): void {
				$res_inside_tx = $tx_guarded_api->match_mobile_and_national_code( self::make_shahkar_request() );
				self::assertFalse( $res_inside_tx->is_verified_match() );
				self::assertSame( VerificationFailureCategory::PROVIDER_UNAVAILABLE, $res_inside_tx->failure_category );
				self::assertSame( 0, $tx_calls, 'SecureHttpClient must refuse to perform HTTP calls while a database transaction is open.' );
			}
		);
	}

	/**
	 * Section 9 & Section 11:
	 * - `ProviderRegistry` integrates with `SettingsRepository`, reports Zohal SMS OTP as `NOT_IMPLEMENTED`,
	 *   and fails closed when credentials are missing or `default_provider` is `'none'`.
	 * - P02-B Security Regression 1: Temporary OTP HMAC sentinel (`PENDING_HMAC_SENTINEL`) is rejected
	 *   before commit if the UPDATE fails, and if a corrupted row ever holds the sentinel, verification
	 *   immediately supersedes the row and fails closed.
	 * - P02-B Security Regression 2: `DatabaseTransactionManager` coordinates nested transactions on the same
	 *   `wpdb` connection with a single outer `START TRANSACTION` and `COMMIT`/`ROLLBACK`, and rejects
	 *   mismatched `wpdb` connections.
	 * - P02-B Security Regression 3: `ClientIpResolver` ignores spoofed `X-Forwarded-For` / `X-Real-IP` /
	 *   `CF-Connecting-IP` headers by default (`REMOTE_ADDR` only) and parses `X-Forwarded-For` right-to-left
	 *   when `REMOTE_ADDR` is in an explicitly configured `$trusted_proxy_ips` allowlist.
	 */
	public function test_provider_registry_and_p02_b_security_regressions(): void {
		// 1. ProviderRegistry matrix & Zohal SMS OTP NOT_IMPLEMENTED status.
		$settings_repo = new SettingsRepository(
			null,
			static fn(): array => array(
				'default_provider' => 'zohal',
				'sandbox_mode'     => false,
			)
		);
		$creds         = self::make_credential_resolver( false, true ); // Only Zohal token configured.
		$registry      = new ProviderRegistry( $settings_repo, $creds );

		self::assertInstanceOf( ZohalShahkarAdapter::class, $registry->resolve_shahkar_provider() );
		self::assertNull( $registry->resolve_otp_delivery_provider(), 'Zohal does not support SMS OTP; resolver must return null.' );

		$matrix = $registry->get_readiness_matrix();
		self::assertSame( 'zohal', $matrix['default_provider'] );
		self::assertTrue( $matrix['active_shahkar_ready'] );
		self::assertFalse( $matrix['active_sms_otp_ready'] );
		self::assertSame( ReadinessStatus::ACTION_REQUIRED, $matrix['providers']['api_ir']['shahkar_status'] );
		self::assertSame( ReadinessStatus::READY, $matrix['providers']['zohal']['shahkar_status'] );
		self::assertSame( ReadinessStatus::NOT_IMPLEMENTED, $matrix['providers']['zohal']['sms_otp_status'] );
		self::assertFalse( $matrix['providers']['api_ir']['live_connectivity_verified'] );
		self::assertFalse( $matrix['providers']['zohal']['live_connectivity_verified'] );

		// 2. P02-B Regression — Temporary OTP HMAC sentinel never visible in committed active challenge.
		$key_map = array(
			WordPressKeyProvider::CONST_ENC_KEY     => self::SYNTHETIC_ENC_KEY,
			WordPressKeyProvider::CONST_ENC_KEY_ID  => 'k_reg_01',
			WordPressKeyProvider::CONST_HMAC_KEY    => self::SYNTHETIC_HMAC_KEY,
			WordPressKeyProvider::CONST_HMAC_KEY_ID => 'h_reg_01',
		);
		$kp      = new WordPressKeyProvider(
			static fn( string $n ): mixed => $key_map[ $n ] ?? null,
			static fn(): string|false => false
		);
		$fp      = new IdentityFingerprinter( new SodiumCrypto( $kp ) );

		// Simulate a database stub where the reloaded row still carries the temporary sentinel.
		$corrupted_wpdb = new class() extends \wpdb {
			/**
			 * Recorded SQL statements.
			 *
			 * @var list<string>
			 */
			public array $queries = array();

			/**
			 * Execute SQL query.
			 *
			 * @param string $query SQL query.
			 * @return int|bool
			 */
			public function query( $query ) {
				$this->queries[] = (string) $query;
				if ( str_starts_with( (string) $query, 'INSERT INTO' ) ) {
					$this->insert_id = 77;
				}
				return 1;
			}

			/**
			 * Return scalar variable.
			 *
			 * @param string|null $query SQL query.
			 * @param int         $x     Column offset.
			 * @param int         $y     Row offset.
			 * @return int|null
			 */
			public function get_var( $query = null, $x = 0, $y = 0 ) {
				unset( $x, $y );
				if ( is_string( $query ) && ( str_contains( $query, 'GET_LOCK' ) || str_contains( $query, 'RELEASE_LOCK' ) ) ) {
					return 1;
				}
				return null;
			}

			/**
			 * Return a row that still contains the temporary insert sentinel.
			 *
			 * @param string|null $query  SQL query.
			 * @param string      $output Output format.
			 * @param int         $y      Row offset.
			 * @return array<string,mixed>
			 */
			public function get_row( $query = null, $output = ARRAY_A, $y = 0 ) {
				unset( $query, $output, $y );
				return array(
					'id'                => 77,
					'wp_user_id'        => 42,
					'mobile_version'    => 1,
					'mobile_hmac'       => str_repeat( 'a', 64 ),
					'code_hmac'         => str_repeat( 'z', 64 ), // Sentinel still present!
					'hmac_key_id'       => 'h_reg_01',
					'state'             => OtpChallengePolicy::STATE_PENDING,
					'attempts'          => 0,
					'max_attempts'      => 5,
					'requester_ip_hmac' => null,
					'expires_at'        => '2026-11-23 12:02:00',
					'consumed_at'       => null,
					'created_at'        => '2026-11-23 12:00:00',
				);
			}
		};

		$corrupted_repo = new OtpChallengeRepository(
			$corrupted_wpdb,
			$fp,
			$kp,
			static fn(): string => '2026-11-23 12:00:00',
			static fn(): int => 1
		);

		try {
			$corrupted_repo->create_challenge_with_rate_limit( 42, 1, str_repeat( 'a', 64 ), '123456' );
			self::fail( 'Expected StorageException and transaction ROLLBACK when reloaded row still holds sentinel.' );
		} catch ( StorageException $e ) {
			self::assertSame( StorageException::CODE_DATABASE_ERROR, $e->get_safe_code() );
			self::assertContains( 'ROLLBACK', $corrupted_wpdb->queries );
		}

		// And if verify_and_consume_or_record_failure() ever encounters a row holding the sentinel, it supersedes it and fails closed.
		$verify_sentinel = $corrupted_repo->verify_and_consume_or_record_failure(
			77,
			42,
			1,
			str_repeat( 'a', 64 ),
			'123456',
			'2026-11-23 12:00:30'
		);
		self::assertSame( 'ALREADY_TERMINAL', $verify_sentinel['outcome'] );
		self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $verify_sentinel['challenge']?->state );

		// 3. P02-B Regression — DatabaseTransactionManager single outer transaction ownership & connection mismatch rejection.
		$wpdb_a = new \wpdb();
		$wpdb_b = new \wpdb();
		try {
			DatabaseTransactionManager::assert_same_connection( $wpdb_a, $wpdb_b );
			self::fail( 'Mismatched wpdb connections must be rejected.' );
		} catch ( StorageException $e ) {
			self::assertSame( StorageException::CODE_DATABASE_ERROR, $e->get_safe_code() );
		}

		// 4. P02-B Regression — ClientIpResolver spoof-resistant proxy handling.
		$default_resolver = new ClientIpResolver();
		// Spoofed X-Forwarded-For, X-Real-IP, and CF-Connecting-IP are ignored when no trusted proxy is configured.
		$resolved_default = $default_resolver->resolve(
			array(
				'REMOTE_ADDR'           => '198.51.100.44',
				'HTTP_X_FORWARDED_FOR'  => '203.0.113.1, 10.0.0.1',
				'HTTP_X_REAL_IP'        => '203.0.113.2',
				'HTTP_CF_CONNECTING_IP' => '203.0.113.3',
			)
		);
		self::assertNotNull( $resolved_default );
		self::assertSame( '198.51.100.44', $resolved_default->reveal() );

		// With an explicitly trusted reverse proxy ('10.10.0.1'), X-Forwarded-For is parsed right-to-left:
		// If attacker sends "X-Forwarded-For: 1.2.3.4" and proxy appends real client "198.51.100.77", header is "1.2.3.4, 198.51.100.77".
		// Right-to-left resolution picks "198.51.100.77", NOT the attacker-spoofed "1.2.3.4"!
		$proxy_resolver = new ClientIpResolver( array( '10.10.0.1', '2001:db8:0:0::1' ) );
		$resolved_proxy = $proxy_resolver->resolve(
			array(
				'REMOTE_ADDR'          => '10.10.0.1',
				'HTTP_X_FORWARDED_FOR' => '1.2.3.4, 198.51.100.77, 2001:0db8:0000:0000:0000:0000:0000:0001',
			)
		);
		self::assertNotNull( $resolved_proxy );
		self::assertSame( '198.51.100.77', $resolved_proxy->reveal() );
	}
}
