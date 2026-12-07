<?php
/**
 * Internal verification workflow orchestration service (Phase P02-D).
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;
use SensitiveParameter;
use Throwable;
use WPIG\Audit\AuditService;
use WPIG\Privacy\ConsentRecord;
use WPIG\Privacy\ConsentRepository;
use WPIG\Providers\ProviderRegistry;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\IdentityNormalizer;
use WPIG\Security\ValidationException;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\StorageException;

/**
 * Coordinates the complete internal identity verification workflow:
 *
 * `UNVERIFIED -> MOBILE_VERIFIED -> SHAHKAR_PENDING -> SHAHKAR_VERIFIED -> IDENTITY_BOUND`
 *
 * Security & Trust Boundary Invariants:
 * - Never trusts caller-supplied user IDs, blog IDs, profile versions, or verification states.
 * - Derives actor and site context exclusively from `AuthenticationContext`.
 * - Enforces active, purpose-appropriate consent in `wpig_consents` before any external PII dispatch
 *   and again before final identity binding.
 * - Requires verified mobile OTP possession (`mobile_verified_at !== null`) before Shahkar inquiry.
 * - Never executes external HTTP calls while any database transaction is open.
 * - Persists `PENDING` Shahkar attempts before HTTP, re-validates consent and profile versions after HTTP,
 *   and issues single-use `VerificationAuthorityGrant` instances solely from persisted `VERIFIED` evidence.
 * - Delegates final identity binding exclusively to `ProfileAccessBoundary::bind_verified_identity_with_evidence()`.
 */
final class VerificationWorkflowService {

	/**
	 * Default Shahkar evidence freshness window in seconds (15 minutes).
	 */
	public const DEFAULT_EVIDENCE_TTL_SECONDS = 900;

	/**
	 * Authentication context.
	 *
	 * @var AuthenticationContext
	 */
	private AuthenticationContext $auth_context;

	/**
	 * Authorization service.
	 *
	 * @var AuthorizationService
	 */
	private AuthorizationService $authorization_service;

	/**
	 * Consent repository.
	 *
	 * @var ConsentRepository
	 */
	private ConsentRepository $consent_repository;

	/**
	 * Profile repository.
	 *
	 * @var ProfileRepository
	 */
	private ProfileRepository $profile_repository;

	/**
	 * Profile access boundary.
	 *
	 * @var ProfileAccessBoundary
	 */
	private ProfileAccessBoundary $profile_boundary;

	/**
	 * OTP challenge service.
	 *
	 * @var OtpChallengeService
	 */
	private OtpChallengeService $otp_service;

	/**
	 * Verification evidence repository.
	 *
	 * @var VerificationEvidenceRepository
	 */
	private VerificationEvidenceRepository $evidence_repository;

	/**
	 * Provider registry.
	 *
	 * @var ProviderRegistry
	 */
	private ProviderRegistry $provider_registry;

	/**
	 * Audit service.
	 *
	 * @var AuditService
	 */
	private AuditService $audit_service;

	/**
	 * Identity fingerprinter.
	 *
	 * @var IdentityFingerprinter
	 */
	private IdentityFingerprinter $fingerprinter;

	/**
	 * Internal authority secret.
	 *
	 * @var string
	 */
	private string $authority_secret;

	/**
	 * Evidence TTL in seconds.
	 *
	 * @var int
	 */
	private int $evidence_ttl_seconds;

	/**
	 * Clock callback returning current Unix timestamp.
	 *
	 * @var callable(): int
	 */
	private $clock_fn;

	/**
	 * Construct the verification workflow service.
	 *
	 * @param AuthenticationContext          $auth_context          Authenticated WordPress principal context.
	 * @param AuthorizationService           $authorization_service Capability and ownership authorizer.
	 * @param ConsentRepository              $consent_repository    Persisted consent repository.
	 * @param ProfileRepository              $profile_repository    Encrypted profile repository.
	 * @param ProfileAccessBoundary          $profile_boundary      Authoritative profile access boundary.
	 * @param OtpChallengeService            $otp_service           Secure OTP challenge engine.
	 * @param VerificationEvidenceRepository $evidence_repository   Shahkar evidence repository.
	 * @param ProviderRegistry               $provider_registry     Configured provider resolver.
	 * @param AuditService                   $audit_service         PII-free audit service.
	 * @param IdentityFingerprinter          $fingerprinter         HMAC fingerprinter.
	 * @param string                         $authority_secret      32-byte internal authority grant secret.
	 * @param int                            $evidence_ttl_seconds  Freshness window for VERIFIED Shahkar evidence (`60..3600`).
	 * @param callable|null                  $clock_fn              Optional Unix timestamp clock for deterministic testing.
	 * @throws RuntimeException If `$authority_secret` is shorter than 32 bytes or `$evidence_ttl_seconds` is out of range.
	 */
	public function __construct(
		AuthenticationContext $auth_context,
		AuthorizationService $authorization_service,
		ConsentRepository $consent_repository,
		ProfileRepository $profile_repository,
		ProfileAccessBoundary $profile_boundary,
		OtpChallengeService $otp_service,
		VerificationEvidenceRepository $evidence_repository,
		ProviderRegistry $provider_registry,
		AuditService $audit_service,
		IdentityFingerprinter $fingerprinter,
		#[SensitiveParameter] string $authority_secret,
		int $evidence_ttl_seconds = self::DEFAULT_EVIDENCE_TTL_SECONDS,
		?callable $clock_fn = null
	) {
		if ( strlen( $authority_secret ) < 32 ) {
			throw new RuntimeException( 'VerificationWorkflowService requires an authority secret of at least 32 bytes.' );
		}
		if ( $evidence_ttl_seconds < 60 || $evidence_ttl_seconds > 3600 ) {
			throw new RuntimeException( 'Evidence TTL must be between 60 and 3600 seconds.' );
		}

		$this->auth_context          = $auth_context;
		$this->authorization_service = $authorization_service;
		$this->consent_repository    = $consent_repository;
		$this->profile_repository    = $profile_repository;
		$this->profile_boundary      = $profile_boundary;
		$this->otp_service           = $otp_service;
		$this->evidence_repository   = $evidence_repository;
		$this->provider_registry     = $provider_registry;
		$this->audit_service         = $audit_service;
		$this->fingerprinter         = $fingerprinter;
		$this->authority_secret      = $authority_secret;
		$this->evidence_ttl_seconds  = $evidence_ttl_seconds;
		$this->clock_fn              = $clock_fn ?? static fn(): int => time();
	}

	/**
	 * Derive the current logical workflow milestone for the authenticated user.
	 *
	 * @throws AuthorizationException If the caller is not authenticated or not authorized.
	 */
	public function get_workflow_state(): string {
		$actor_user_id = $this->auth_context->resolve_principal_id();
		$blog_id       = $this->resolve_blog_id();
		$this->authorization_service->assert_can_modify_own_profile( $actor_user_id, $actor_user_id, $blog_id );

		$profile = $this->profile_repository->find_by_user_id( $actor_user_id );
		if ( null === $profile ) {
			return VerificationWorkflowResult::MILESTONE_UNVERIFIED;
		}

		return $this->derive_milestone_from_profile( $profile, $blog_id );
	}

	/**
	 * Issue and deliver an SMS OTP challenge for the authenticated user's current profile mobile.
	 *
	 * @param string      $client_ip       Trusted client IP resolved via `ClientIpResolver`.
	 * @param string|null $idempotency_key Optional caller idempotency key.
	 * @return array<string, mixed>
	 * @throws ValidationException If mobile number is missing or invalid.
	 */
	public function request_mobile_otp( string $client_ip = '', ?string $idempotency_key = null ): array {
		$actor_user_id = $this->auth_context->resolve_principal_id();
		$blog_id       = $this->resolve_blog_id();
		$this->authorization_service->assert_can_modify_own_profile( $actor_user_id, $actor_user_id, $blog_id );

		$consent = $this->require_active_consent( $actor_user_id, ConsentRepository::PURPOSE_MOBILE_OTP );
		$profile = $this->require_unbound_profile( $actor_user_id );

		if ( null === $profile->mobile_hmac || '' === $profile->mobile_hmac ) {
			throw new ValidationException( 'WPIG_WORKFLOW_MOBILE_REQUIRED', 'A normalized mobile number is required before requesting OTP.' );
		}

		return $this->otp_service->request_challenge(
			$actor_user_id,
			$actor_user_id,
			$profile->mobile_version,
			$consent,
			$client_ip,
			$blog_id,
			$idempotency_key
		);
	}

	/**
	 * Verify a submitted OTP code for the authenticated user.
	 *
	 * Establishes mobile possession (`mobile_verified_at`) only; never establishes national-code ownership.
	 *
	 * @param int    $challenge_id OTP challenge ID.
	 * @param string $otp_code     Submitted OTP code.
	 * @return array<string, mixed>
	 * @throws AuthorizationException If unauthenticated, unauthorized, or missing active consent.
	 */
	public function verify_mobile_otp( int $challenge_id, #[SensitiveParameter] string $otp_code ): array {
		$actor_user_id = $this->auth_context->resolve_principal_id();
		$blog_id       = $this->resolve_blog_id();
		$this->authorization_service->assert_can_modify_own_profile( $actor_user_id, $actor_user_id, $blog_id );

		$consent = $this->require_active_consent( $actor_user_id, ConsentRepository::PURPOSE_MOBILE_OTP );
		$profile = $this->require_unbound_profile( $actor_user_id );

		return $this->otp_service->verify_challenge(
			$actor_user_id,
			$actor_user_id,
			$challenge_id,
			$profile->mobile_version,
			$otp_code,
			$consent,
			$blog_id
		);
	}

	/**
	 * Execute a Shahkar ownership inquiry for the authenticated user and persist authoritative evidence.
	 *
	 * @param string      $national_code   Submitted Iranian national code.
	 * @param string      $mobile          Submitted Iranian mobile number.
	 * @param string|null $idempotency_key Optional caller idempotency key.
	 * @return VerificationWorkflowResult
	 * @throws RuntimeException If executed inside an open database transaction.
	 */
	public function execute_shahkar_verification(
		#[SensitiveParameter] string $national_code,
		#[SensitiveParameter] string $mobile,
		?string $idempotency_key = null
	): VerificationWorkflowResult {
		if ( DatabaseTransactionManager::is_in_transaction( $this->profile_boundary->get_wpdb() ) ) {
			throw new RuntimeException( 'WPIG_WORKFLOW_HTTP_INSIDE_DB_TRANSACTION' );
		}

		$actor_user_id = $this->auth_context->resolve_principal_id();
		$blog_id       = $this->resolve_blog_id();
		$this->authorization_service->assert_can_modify_own_profile( $actor_user_id, $actor_user_id, $blog_id );

		// 1. Pre-HTTP consent, profile, OTP freshness, and input validation.
		$this->require_active_consent( $actor_user_id, ConsentRepository::PURPOSE_IDENTITY_VERIFICATION );
		$profile = $this->require_unbound_profile( $actor_user_id );

		if ( null === $profile->mobile_verified_at ) {
			return VerificationWorkflowResult::failed(
				VerificationWorkflowResult::MILESTONE_UNVERIFIED,
				VerificationFailureCategory::INVALID_INPUT,
				'WPIG_WORKFLOW_MOBILE_OTP_REQUIRED',
				null,
				$profile
			);
		}

		$normalized_national_code = IdentityNormalizer::normalize_national_code( $national_code );
		$normalized_mobile        = IdentityNormalizer::normalize_mobile( $mobile );
		$national_code_hmac       = $this->fingerprinter->fingerprint_national_code( $normalized_national_code );
		$mobile_hmac              = $this->fingerprinter->fingerprint_mobile( $normalized_mobile );

		if (
			null === $profile->national_code_hmac
			|| ! hash_equals( $profile->national_code_hmac, $national_code_hmac )
			|| null === $profile->mobile_hmac
			|| ! hash_equals( $profile->mobile_hmac, $mobile_hmac )
		) {
			return VerificationWorkflowResult::failed(
				VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED,
				VerificationFailureCategory::IDENTITY_MISMATCH,
				'WPIG_WORKFLOW_IDENTITY_DATA_MISMATCH',
				null,
				$profile
			);
		}

		$now_unix = ( $this->clock_fn )();
		$now_utc  = $this->format_utc( $now_unix );

		// 2. Idempotency: reuse fresh VERIFIED Shahkar evidence if already present for exact versions.
		$existing_fresh = $this->evidence_repository->find_latest_fresh_shahkar_evidence(
			$actor_user_id,
			$profile->identity_version,
			$profile->mobile_version,
			$national_code_hmac,
			$now_utc
		);
		if ( null !== $existing_fresh ) {
			return VerificationWorkflowResult::succeeded(
				VerificationWorkflowResult::MILESTONE_SHAHKAR_VERIFIED,
				$existing_fresh->id,
				$profile,
				true
			);
		}

		// 3. Concurrency guard + PENDING persistence serialized via advisory lock (released before HTTP).
		$wpdb      = $this->profile_boundary->get_wpdb();
		$lock_name = 'wpig_shahkar_' . $blog_id . '_' . $actor_user_id;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$lock_result = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $lock_name ) );
		if ( null !== $lock_result && '1' !== (string) $lock_result ) {
			return VerificationWorkflowResult::failed(
				VerificationWorkflowResult::MILESTONE_SHAHKAR_PENDING,
				VerificationFailureCategory::RATE_LIMITED,
				'WPIG_WORKFLOW_SHAHKAR_INFLIGHT',
				null,
				$profile
			);
		}
		$locked = '1' === (string) $lock_result;

		try {
			$inflight_since_utc = $this->format_utc( $now_unix - 120 );
			if ( $this->evidence_repository->has_inflight_attempt( VerificationOperation::SHAHKAR, $national_code_hmac, $inflight_since_utc ) ) {
				return VerificationWorkflowResult::failed(
					VerificationWorkflowResult::MILESTONE_SHAHKAR_PENDING,
					VerificationFailureCategory::RATE_LIMITED,
					'WPIG_WORKFLOW_SHAHKAR_INFLIGHT',
					null,
					$profile
				);
			}

			// 4. Resolve configured Shahkar provider before creating a PENDING attempt.
			$provider = $this->provider_registry->resolve_shahkar_provider();
			if ( null === $provider || ! $provider->is_configured() ) {
				return VerificationWorkflowResult::failed(
					VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED,
					VerificationFailureCategory::PROVIDER_UNAVAILABLE,
					'WPIG_WORKFLOW_PROVIDER_NOT_CONFIGURED',
					null,
					$profile
				);
			}

			$attempt_idempotency_key = $idempotency_key ?? bin2hex( random_bytes( 32 ) );
			$correlation_id          = $this->generate_uuid_v4();

			// 5. Persist PENDING attempt BEFORE external HTTP (no DB transaction held during HTTP).
			$pending_attempt = $this->evidence_repository->create_pending_attempt(
				$actor_user_id,
				$profile->identity_version,
				$profile->mobile_version,
				$profile->card_version,
				VerificationOperation::SHAHKAR,
				$provider->get_provider_slug(),
				$attempt_idempotency_key,
				$national_code_hmac,
				$now_utc
			);
		} finally {
			if ( $locked ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
			}
		}

		$attempt_id = (int) $pending_attempt->id;

		// 6. Execute external Shahkar inquiry outside any DB transaction.
		$match_result = $provider->match_mobile_and_national_code(
			new ShahkarMatchRequest(
				$actor_user_id,
				$blog_id,
				$profile->identity_version,
				$profile->mobile_version,
				$normalized_national_code,
				$normalized_mobile,
				$correlation_id,
				$attempt_idempotency_key
			)
		);

		$post_unix = ( $this->clock_fn )();
		$post_utc  = $this->format_utc( $post_unix );

		// 7. Post-HTTP re-validation: consent must still be active and profile versions must be unchanged.
		$post_consent = $this->consent_repository->find_active_consent(
			$actor_user_id,
			ConsentRepository::PURPOSE_IDENTITY_VERIFICATION
		);
		$post_profile = $this->profile_repository->find_by_user_id( $actor_user_id );

		if (
			null === $post_consent
			|| null === $post_profile
			|| ProfileRecord::BINDING_BOUND === $post_profile->binding_state
			|| null === $post_profile->mobile_verified_at
			|| $post_profile->identity_version !== $profile->identity_version
			|| $post_profile->mobile_version !== $profile->mobile_version
			|| null === $post_profile->national_code_hmac
			|| ! hash_equals( $post_profile->national_code_hmac, $national_code_hmac )
		) {
			$this->evidence_repository->complete_shahkar_attempt(
				$attempt_id,
				$actor_user_id,
				ShahkarMatchResult::indeterminate(
					$provider->get_provider_slug(),
					VerificationFailureCategory::VERSION_SUPERSEDED,
					$correlation_id
				),
				null,
				$post_profile?->identity_version,
				$post_profile?->mobile_version,
				$post_utc
			);

			return VerificationWorkflowResult::failed(
				VerificationWorkflowResult::MILESTONE_UNVERIFIED,
				VerificationFailureCategory::VERSION_SUPERSEDED,
				'WPIG_WORKFLOW_STALE_STATE_DURING_SHAHKAR',
				$attempt_id,
				$post_profile
			);
		}

		// 8. Map strict provider outcome to persisted evidence.
		if ( ShahkarMatchResult::OUTCOME_MATCHED === $match_result->outcome ) {
			$expires_at_utc = $this->format_utc( $post_unix + $this->evidence_ttl_seconds );
			$this->evidence_repository->complete_shahkar_attempt(
				$attempt_id,
				$actor_user_id,
				$match_result,
				$expires_at_utc,
				$post_profile->identity_version,
				$post_profile->mobile_version,
				$post_utc
			);

			$this->record_workflow_audit( $actor_user_id, 'shahkar_verified', $correlation_id );

			return VerificationWorkflowResult::succeeded(
				VerificationWorkflowResult::MILESTONE_SHAHKAR_VERIFIED,
				$attempt_id,
				$post_profile
			);
		}

		$failure_category = $match_result->failure_category;
		$this->evidence_repository->complete_shahkar_attempt(
			$attempt_id,
			$actor_user_id,
			$match_result,
			null,
			$post_profile->identity_version,
			$post_profile->mobile_version,
			$post_utc
		);

		$this->record_workflow_audit( $actor_user_id, 'shahkar_failed', $correlation_id );

		return VerificationWorkflowResult::failed(
			VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED,
			$failure_category,
			ShahkarMatchResult::OUTCOME_MISMATCHED === $match_result->outcome
				? 'WPIG_WORKFLOW_SHAHKAR_MISMATCH'
				: 'WPIG_WORKFLOW_SHAHKAR_INDETERMINATE',
			$attempt_id,
			$post_profile
		);
	}

	/**
	 * Bind the authenticated user's identity using a persisted, fresh, VERIFIED Shahkar evidence record.
	 *
	 * @param int $evidence_id Persisted `wpig_verifications` evidence ID.
	 * @return VerificationWorkflowResult
	 * @throws AuthorizationException If unauthenticated, unauthorized, consent missing, or evidence invalid.
	 * @throws StorageException       On duplicate national-code conflict or version conflict.
	 */
	public function bind_verified_identity( int $evidence_id ): VerificationWorkflowResult {
		$actor_user_id = $this->auth_context->resolve_principal_id();
		$blog_id       = $this->resolve_blog_id();
		$this->authorization_service->assert_can_modify_own_profile( $actor_user_id, $actor_user_id, $blog_id );

		$consent = $this->require_active_consent( $actor_user_id, ConsentRepository::PURPOSE_IDENTITY_VERIFICATION );
		$profile = $this->require_unbound_profile( $actor_user_id );

		if ( null === $profile->mobile_verified_at || null === $profile->national_code_hmac ) {
			AuthorizationException::raise(
				AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED,
				'Cannot bind identity without verified mobile possession and national code.'
			);
		}

		$evidence = $this->evidence_repository->find_by_id( $evidence_id );
		if ( null === $evidence ) {
			AuthorizationException::raise(
				AuthorizationException::CODE_BINDING_AUTHORITY_REQUIRED,
				'Authoritative Shahkar verification evidence record was not found.'
			);
		}

		$now_unix = ( $this->clock_fn )();
		$now_utc  = $this->format_utc( $now_unix );

		$grant = VerificationAuthorityGrant::issue_from_verified_evidence(
			$this->authority_secret,
			$evidence,
			$blog_id,
			$actor_user_id,
			$profile->identity_version,
			$profile->mobile_version,
			$profile->national_code_hmac,
			$now_utc,
			VerificationAuthorityGrant::DEFAULT_TTL_SECONDS,
			$now_unix
		);

		$bound_profile = $this->profile_boundary->bind_verified_identity_with_evidence(
			$actor_user_id,
			$actor_user_id,
			$profile->identity_version,
			$profile->mobile_version,
			$grant,
			$consent,
			$blog_id
		);

		$this->record_workflow_audit( $actor_user_id, 'identity_bound', $evidence->provider_reference );

		return VerificationWorkflowResult::succeeded(
			VerificationWorkflowResult::MILESTONE_IDENTITY_BOUND,
			$evidence_id,
			$bound_profile
		);
	}

	/**
	 * Execute Shahkar verification and immediately bind the identity if VERIFIED.
	 *
	 * @param string      $national_code   Submitted Iranian national code.
	 * @param string      $mobile          Submitted Iranian mobile number.
	 * @param string|null $idempotency_key Optional caller idempotency key.
	 * @return VerificationWorkflowResult
	 */
	public function verify_shahkar_and_bind(
		#[SensitiveParameter] string $national_code,
		#[SensitiveParameter] string $mobile,
		?string $idempotency_key = null
	): VerificationWorkflowResult {
		$shahkar_result = $this->execute_shahkar_verification( $national_code, $mobile, $idempotency_key );
		if ( ! $shahkar_result->success || null === $shahkar_result->evidence_id ) {
			return $shahkar_result;
		}

		return $this->bind_verified_identity( $shahkar_result->evidence_id );
	}

	/**
	 * Resolve the current blog ID.
	 */
	private function resolve_blog_id(): int {
		return function_exists( 'get_current_blog_id' ) ? max( 1, (int) get_current_blog_id() ) : 1;
	}

	/**
	 * Verify that active, purpose-appropriate consent exists for the user.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $purpose Consent purpose.
	 * @return ConsentRecord
	 * @throws AuthorizationException If consent is missing or withdrawn.
	 */
	private function require_active_consent( int $user_id, string $purpose ): ConsentRecord {
		$consent = $this->consent_repository->find_active_consent( $user_id, $purpose );
		if ( null === $consent ) {
			$consent = $this->consent_repository->find_active_consent(
				$user_id,
				ConsentRepository::PURPOSE_IDENTITY_VERIFICATION
			);
		}

		if ( null === $consent ) {
			AuthorizationException::raise(
				AuthorizationException::CODE_CONSENT_REQUIRED,
				'Active user consent is required before processing verification data.'
			);
		}

		return $consent;
	}

	/**
	 * Load the user's profile and verify it is not already BOUND.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return ProfileRecord
	 * @throws ValidationException If profile is missing or already BOUND.
	 */
	private function require_unbound_profile( int $user_id ): ProfileRecord {
		$profile = $this->profile_repository->find_by_user_id( $user_id );
		if ( null === $profile ) {
			throw new ValidationException( 'WPIG_WORKFLOW_PROFILE_NOT_FOUND', 'An identity profile must exist before verification can proceed.' );
		}

		if ( ProfileRecord::BINDING_BOUND === $profile->binding_state ) {
			throw new ValidationException( 'WPIG_WORKFLOW_ALREADY_BOUND', 'Identity profile is already permanently bound.' );
		}

		return $profile;
	}

	/**
	 * Derive the current logical milestone from a persisted profile and evidence state.
	 *
	 * @param ProfileRecord $profile Persisted profile record.
	 * @param int           $blog_id Active blog ID.
	 * @return string
	 */
	private function derive_milestone_from_profile( ProfileRecord $profile, int $blog_id ): string {
		unset( $blog_id );

		if ( ProfileRecord::BINDING_BOUND === $profile->binding_state ) {
			return VerificationWorkflowResult::MILESTONE_IDENTITY_BOUND;
		}

		if ( null === $profile->mobile_verified_at ) {
			return VerificationWorkflowResult::MILESTONE_UNVERIFIED;
		}

		if ( null !== $profile->national_code_hmac ) {
			$now_unix = ( $this->clock_fn )();
			$now_utc  = $this->format_utc( $now_unix );
			$fresh    = $this->evidence_repository->find_latest_fresh_shahkar_evidence(
				$profile->wp_user_id,
				$profile->identity_version,
				$profile->mobile_version,
				$profile->national_code_hmac,
				$now_utc
			);
			if ( null !== $fresh ) {
				return VerificationWorkflowResult::MILESTONE_SHAHKAR_VERIFIED;
			}

			$inflight_since_utc = $this->format_utc( $now_unix - 120 );
			if ( $this->evidence_repository->has_inflight_attempt( VerificationOperation::SHAHKAR, $profile->national_code_hmac, $inflight_since_utc ) ) {
				return VerificationWorkflowResult::MILESTONE_SHAHKAR_PENDING;
			}
		}

		return VerificationWorkflowResult::MILESTONE_MOBILE_VERIFIED;
	}

	/**
	 * Generate a canonical UUID v4 string.
	 */
	private function generate_uuid_v4(): string {
		$bytes    = random_bytes( 16 );
		$bytes[6] = chr( ( ord( $bytes[6] ) & 0x0f ) | 0x40 );
		$bytes[8] = chr( ( ord( $bytes[8] ) & 0x3f ) | 0x80 );
		$hex      = bin2hex( $bytes );
		return sprintf(
			'%s-%s-%s-%s-%s',
			substr( $hex, 0, 8 ),
			substr( $hex, 8, 4 ),
			substr( $hex, 12, 4 ),
			substr( $hex, 16, 4 ),
			substr( $hex, 20, 12 )
		);
	}

	/**
	 * Format a Unix timestamp as UTC `Y-m-d H:i:s`.
	 *
	 * @param int $unix_timestamp Unix timestamp.
	 * @return string
	 */
	private function format_utc( int $unix_timestamp ): string {
		return ( new DateTimeImmutable( '@' . $unix_timestamp ) )
			->setTimezone( new DateTimeZone( 'UTC' ) )
			->format( 'Y-m-d H:i:s' );
	}

	/**
	 * Record a PII-free audit event for workflow milestones.
	 *
	 * @param int         $user_id        WordPress user ID.
	 * @param string      $action         Workflow action suffix.
	 * @param string|null $correlation_id Optional correlation reference.
	 */
	private function record_workflow_audit( int $user_id, string $action, ?string $correlation_id = null ): void {
		try {
			$this->audit_service->record(
				'workflow_' . $action,
				'success',
				$user_id,
				$user_id,
				array(),
				$correlation_id
			);
		} catch ( Throwable $exception ) {
			unset( $exception ); // Audit failures must not mask primary workflow outcomes.
		}
	}
}
