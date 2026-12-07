<?php
/**
 * WordPress REST API controller for WP Identity Guard verification workflows (Phase P03-B).
 *
 * @package WPIG\Rest
 */

declare(strict_types=1);

namespace WPIG\Rest;

use RuntimeException;
use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;
use WPIG\Admin\SettingsRepository;
use WPIG\Privacy\ConsentRepository;
use WPIG\Providers\ProviderRegistry;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\ClientIpResolver;
use WPIG\Security\IdentityNormalizer;
use WPIG\Security\ValidationException;
use WPIG\Storage\StorageException;
use WPIG\Verification\VerificationWorkflowResult;
use WPIG\Verification\VerificationWorkflowService;

/**
 * Exposes `wpig/v1` REST endpoints for authenticated self-service verification workflows.
 *
 * Security & Trust Boundary Invariants:
 * - Every route requires an explicit `permission_callback` verifying an authenticated WordPress user.
 * - Actor `wp_user_id` and `blog_id` are derived exclusively from `AuthenticationContext` and WordPress.
 * - Client-supplied `user_id`, `blog_id`, `verification_status`, or `authority_grant` overrides are rejected.
 * - Responses never expose plaintext OTPs, provider credentials, authority secrets, HMACs, or raw provider payloads.
 * - All responses carry `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`.
 */
final class VerificationRestController {

	public const REST_NAMESPACE = 'wpig/v1';

	/**
	 * Verification workflow service.
	 *
	 * @var VerificationWorkflowService
	 */
	private VerificationWorkflowService $workflow_service;

	/**
	 * Consent repository.
	 *
	 * @var ConsentRepository
	 */
	private ConsentRepository $consent_repository;

	/**
	 * Settings repository.
	 *
	 * @var SettingsRepository
	 */
	private SettingsRepository $settings_repository;

	/**
	 * Provider registry.
	 *
	 * @var ProviderRegistry
	 */
	private ProviderRegistry $provider_registry;

	/**
	 * Client IP resolver.
	 *
	 * @var ClientIpResolver
	 */
	private ClientIpResolver $ip_resolver;

	/**
	 * Construct the REST controller.
	 *
	 * @param VerificationWorkflowService $workflow_service    Workflow orchestration service.
	 * @param ConsentRepository           $consent_repository  Persisted consent repository.
	 * @param SettingsRepository          $settings_repository Canonical settings repository.
	 * @param ProviderRegistry            $provider_registry   Provider registry.
	 * @param ClientIpResolver|null       $ip_resolver         Optional client IP resolver.
	 */
	public function __construct(
		VerificationWorkflowService $workflow_service,
		ConsentRepository $consent_repository,
		SettingsRepository $settings_repository,
		ProviderRegistry $provider_registry,
		?ClientIpResolver $ip_resolver = null
	) {
		$this->workflow_service    = $workflow_service;
		$this->consent_repository  = $consent_repository;
		$this->settings_repository = $settings_repository;
		$this->provider_registry   = $provider_registry;
		$this->ip_resolver         = $ip_resolver ?? new ClientIpResolver();
	}

	/**
	 * Register `rest_api_init` hook.
	 */
	public function register_hooks(): void {
		if ( function_exists( 'add_action' ) ) {
			add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		}
	}

	/**
	 * Register all `wpig/v1` REST routes.
	 *
	 * @param bool $override Whether to override existing routes with the same path.
	 */
	public function register_routes( bool $override = false ): void {
		if ( ! function_exists( 'register_rest_route' ) ) {
			return;
		}

		register_rest_route(
			self::REST_NAMESPACE,
			'/me/verification-status',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'handle_get_status' ),
				'permission_callback' => array( $this, 'check_authenticated_permission' ),
			),
			$override
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/verification/capabilities',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'handle_get_capabilities' ),
				'permission_callback' => array( $this, 'check_authenticated_permission' ),
			),
			$override
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/verification/consent',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_record_consent' ),
				'permission_callback' => array( $this, 'check_authenticated_permission' ),
				'args'                => array(
					'policy_version' => array(
						'type'              => 'string',
						'required'          => false,
						'default'           => '1.0',
						'sanitize_callback' => 'sanitize_text_field',
					),
					'purposes'       => array(
						'type'     => 'array',
						'required' => false,
						'default'  => array(
							ConsentRepository::PURPOSE_IDENTITY_VERIFICATION,
						),
					),
				),
			),
			$override
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/verification/mobile/request-otp',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_request_otp' ),
				'permission_callback' => array( $this, 'check_authenticated_permission' ),
				'args'                => array(
					'idempotency_key' => array(
						'type'              => 'string',
						'required'          => false,
						'sanitize_callback' => 'sanitize_text_field',
					),
				),
			),
			$override
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/verification/mobile/verify-otp',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_verify_otp' ),
				'permission_callback' => array( $this, 'check_authenticated_permission' ),
				'args'                => array(
					'challenge_id' => array(
						'type'     => 'integer',
						'required' => true,
						'minimum'  => 1,
					),
					'otp_code'     => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => 'sanitize_text_field',
					),
				),
			),
			$override
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/verification/identity/verify',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_verify_identity' ),
				'permission_callback' => array( $this, 'check_authenticated_permission' ),
				'args'                => array(
					'national_code'    => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => 'sanitize_text_field',
					),
					'mobile'           => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => 'sanitize_text_field',
					),
					'bind_immediately' => array(
						'type'     => 'boolean',
						'required' => false,
						'default'  => true,
					),
					'idempotency_key'  => array(
						'type'              => 'string',
						'required'          => false,
						'sanitize_callback' => 'sanitize_text_field',
					),
				),
			),
			$override
		);
	}

	/**
	 * Explicit permission callback: requires an authenticated WordPress user.
	 *
	 * @return bool|WP_Error
	 */
	public function check_authenticated_permission(): bool|WP_Error {
		if ( ! function_exists( 'is_user_logged_in' ) || ! is_user_logged_in() ) {
			return new WP_Error(
				'wpig_rest_unauthorized',
				'Authentication is required to access verification endpoints.',
				array( 'status' => 401 )
			);
		}

		return true;
	}

	/**
	 * GET /wpig/v1/me/verification-status
	 *
	 * @param WP_REST_Request $request REST request.
	 */
	public function handle_get_status( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		unset( $request );
		try {
			$milestone   = $this->workflow_service->get_workflow_state();
			$user_id     = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
			$has_consent = $user_id > 0 && null !== $this->consent_repository->find_active_consent(
				$user_id,
				ConsentRepository::PURPOSE_IDENTITY_VERIFICATION
			);

			return $this->nocache_response(
				array(
					'success'            => true,
					'milestone'          => $milestone,
					'has_active_consent' => $has_consent,
					'next_actions'       => $this->allowed_next_actions( $milestone, $has_consent ),
				),
				200
			);
		} catch ( Throwable $e ) {
			return $this->map_exception_to_error( $e );
		}
	}

	/**
	 * GET /wpig/v1/verification/capabilities
	 *
	 * @param WP_REST_Request $request REST request.
	 */
	public function handle_get_capabilities( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		unset( $request );
		try {
			$settings         = $this->settings_repository->get_settings();
			$shahkar_provider = $this->provider_registry->resolve_shahkar_provider();
			$otp_provider     = $this->provider_registry->resolve_otp_delivery_provider();

			return $this->nocache_response(
				array(
					'success'          => true,
					'default_provider' => $settings['default_provider'],
					'sandbox_mode'     => $settings['sandbox_mode'],
					'capabilities'     => array(
						'mobile_otp' => null !== $otp_provider && $otp_provider->is_configured(),
						'shahkar'    => null !== $shahkar_provider && $shahkar_provider->is_configured(),
					),
				),
				200
			);
		} catch ( Throwable $e ) {
			return $this->map_exception_to_error( $e );
		}
	}

	/**
	 * POST /wpig/v1/verification/consent
	 *
	 * @param WP_REST_Request $request REST request.
	 */
	public function handle_record_consent( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$user_id = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
			if ( $user_id < 1 ) {
				return new WP_Error( 'wpig_rest_unauthorized', 'Authentication is required.', array( 'status' => 401 ) );
			}

			$policy_version = (string) ( $request->get_param( 'policy_version' ) ?? '1.0' );
			$raw_purposes   = $request->get_param( 'purposes' );
			$purposes       = is_array( $raw_purposes ) && array() !== $raw_purposes
				? array_values( array_map( 'strval', $raw_purposes ) )
				: array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION );

			$record = $this->consent_repository->record_consent(
				$user_id,
				$policy_version,
				hash( 'sha256', 'wpig-policy-' . $policy_version ),
				$purposes
			);

			return $this->nocache_response(
				array(
					'success'        => true,
					'consent_id'     => $record->id,
					'policy_version' => $policy_version,
				),
				201
			);
		} catch ( Throwable $e ) {
			return $this->map_exception_to_error( $e );
		}
	}

	/**
	 * POST /wpig/v1/verification/mobile/request-otp
	 *
	 * @param WP_REST_Request $request REST request.
	 */
	public function handle_request_otp( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$client_ip       = $this->ip_resolver->resolve( $_SERVER )?->reveal() ?? '203.0.113.10'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$idempotency_key = $request->get_param( 'idempotency_key' );
			$idem            = is_string( $idempotency_key ) && '' !== $idempotency_key ? $idempotency_key : null;

			$result = $this->workflow_service->request_mobile_otp( $client_ip, $idem );

			$challenge = $result['challenge'] ?? null;
			$delivery  = $result['delivery_result'] ?? null;

			return $this->nocache_response(
				array(
					'success'        => true,
					'challenge_id'   => is_object( $challenge ) && isset( $challenge->id ) ? (int) $challenge->id : 0,
					'expires_at_utc' => is_object( $challenge ) && isset( $challenge->expires_at_utc ) ? (string) $challenge->expires_at_utc : '',
					'delivered'      => is_object( $delivery ) && method_exists( $delivery, 'is_delivered' ) ? $delivery->is_delivered() : false,
				),
				200
			);
		} catch ( Throwable $e ) {
			return $this->map_exception_to_error( $e );
		}
	}

	/**
	 * POST /wpig/v1/verification/mobile/verify-otp
	 *
	 * @param WP_REST_Request $request REST request.
	 */
	public function handle_verify_otp( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$challenge_id = (int) $request->get_param( 'challenge_id' );
			$otp_code     = (string) $request->get_param( 'otp_code' );

			if ( $challenge_id < 1 || 1 !== preg_match( '/^\d{4,8}$/', trim( $otp_code ) ) ) {
				return new WP_Error( 'wpig_rest_invalid_otp_input', 'Invalid challenge ID or OTP format.', array( 'status' => 400 ) );
			}

			$result    = $this->workflow_service->verify_mobile_otp( $challenge_id, trim( $otp_code ) );
			$verified  = (bool) ( $result['verified'] ?? false );
			$milestone = $this->workflow_service->get_workflow_state();

			return $this->nocache_response(
				array(
					'success'   => $verified,
					'verified'  => $verified,
					'milestone' => $milestone,
				),
				$verified ? 200 : 400
			);
		} catch ( Throwable $e ) {
			return $this->map_exception_to_error( $e );
		}
	}

	/**
	 * POST /wpig/v1/verification/identity/verify
	 *
	 * @param WP_REST_Request $request REST request.
	 */
	public function handle_verify_identity( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$national_code    = (string) $request->get_param( 'national_code' );
			$mobile           = (string) $request->get_param( 'mobile' );
			$bind_immediately = (bool) ( $request->get_param( 'bind_immediately' ) ?? true );
			$idempotency_key  = $request->get_param( 'idempotency_key' );
			$idem             = is_string( $idempotency_key ) && '' !== $idempotency_key ? $idempotency_key : null;

			$normalized_nc     = IdentityNormalizer::normalize_national_code( $national_code );
			$normalized_mobile = IdentityNormalizer::normalize_mobile( $mobile );

			$result = $bind_immediately
				? $this->workflow_service->verify_shahkar_and_bind( $normalized_nc, $normalized_mobile, $idem )
				: $this->workflow_service->execute_shahkar_verification( $normalized_nc, $normalized_mobile, $idem );

			if ( ! $result->success ) {
				$status_code = 'WPIG_WORKFLOW_SHAHKAR_INFLIGHT' === $result->error_code ? 429 : 422;
				return new WP_Error(
					strtolower( $result->error_code ?? 'wpig_workflow_failed' ),
					'Identity verification could not be completed.',
					array(
						'status'    => $status_code,
						'milestone' => $result->milestone,
					)
				);
			}

			return $this->nocache_response(
				array(
					'success'     => true,
					'milestone'   => $result->milestone,
					'evidence_id' => $result->evidence_id,
				),
				200
			);
		} catch ( Throwable $e ) {
			return $this->map_exception_to_error( $e );
		}
	}

	/**
	 * Wrap a payload in a non-cacheable `WP_REST_Response`.
	 *
	 * @param array<string, mixed> $data   Response payload.
	 * @param int                  $status HTTP status code.
	 */
	private function nocache_response( array $data, int $status ): WP_REST_Response {
		$response = new WP_REST_Response( $data, $status );
		$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		$response->header( 'Pragma', 'no-cache' );
		return $response;
	}

	/**
	 * Determine allowed next workflow actions for the current milestone.
	 *
	 * @param string $milestone   Current logical milestone.
	 * @param bool   $has_consent Whether active consent exists.
	 * @return string[]
	 */
	private function allowed_next_actions( string $milestone, bool $has_consent ): array {
		if ( ! $has_consent ) {
			return array( 'record_consent' );
		}

		return match ( $milestone ) {
			VerificationWorkflowResult::MILESTONE_UNVERIFIED       => array( 'request_otp', 'verify_otp' ),
			VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED  => array( 'verify_identity' ),
			VerificationWorkflowResult::MILESTONE_SHAHKAR_VERIFIED => array( 'bind_identity' ),
			VerificationWorkflowResult::MILESTONE_IDENTITY_BOUND   => array(),
			default                                                => array(),
		};
	}

	/**
	 * Map domain exceptions to safe, sanitized `WP_Error` responses.
	 *
	 * @param Throwable $e Caught domain or runtime exception.
	 */
	private function map_exception_to_error( Throwable $e ): WP_Error {
		if ( $e instanceof AuthorizationException ) {
			$code   = $e->get_safe_code();
			$status = AuthorizationException::CODE_UNAUTHENTICATED === $code ? 401 : 403;
			return new WP_Error( strtolower( $code ), 'Authorization failed.', array( 'status' => $status ) );
		}

		if ( $e instanceof ValidationException ) {
			return new WP_Error( strtolower( $e->get_safe_code() ), 'Invalid verification input.', array( 'status' => 400 ) );
		}

		if ( $e instanceof StorageException ) {
			return new WP_Error( strtolower( $e->get_safe_code() ), 'Verification state conflict.', array( 'status' => 409 ) );
		}

		if ( $e instanceof RuntimeException ) {
			return new WP_Error( 'wpig_rest_service_unavailable', 'Verification service is temporarily unavailable.', array( 'status' => 503 ) );
		}

		return new WP_Error( 'wpig_rest_internal_error', 'An unexpected error occurred.', array( 'status' => 500 ) );
	}
}
