<?php
/**
 * High-level service orchestrating the SMS OTP challenge lifecycle (`OtpChallengeService`).
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use SensitiveParameter;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditService;
use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Privacy\ConsentRecord;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\CryptoException;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\StorageException;

/**
 * Coordinates OTP challenge creation, rate-limit evaluation, SMS delivery outside database
 * transactions, constant-time OTP verification, atomic mobile possession recording, and
 * non-PII security auditing (Phase P02-B — Sections 4, 5, 6, 7, 8, 9).
 *
 * Security & Separation-of-Concerns Invariants:
 * - Strictly separates domain policy (`OtpChallengePolicy`), persistence (`OtpChallengeRepository`,
 *   `VerificationEvidenceRepository`, `ProfileAccessBoundary`), and external transport (`OtpDeliveryProviderInterface`).
 * - NEVER executes an external HTTP/SMS provider request inside a database transaction or while holding row/advisory locks.
 * - NEVER logs, persists, or returns plaintext OTP codes to callers or clients.
 * - NEVER directly establishes national-code ownership, Shahkar verification, or `BOUND` identity binding.
 * - Requires authenticated self-ownership (`$actor_user_id === $target_user_id`) and active user consent
 *   via `ProfileAccessBoundary`.
 * - Wipes plaintext OTP and decrypted mobile buffers immediately after `OtpDeliveryProviderInterface::deliver_otp()`.
 */
final class OtpChallengeService {

	/**
	 * Dedicated OTP challenge repository (`wpig_otp_challenges`).
	 *
	 * @var OtpChallengeRepository
	 */
	private OtpChallengeRepository $challenge_repository;

	/**
	 * Verification evidence repository (`wpig_verifications`).
	 *
	 * @var VerificationEvidenceRepository
	 */
	private VerificationEvidenceRepository $evidence_repository;

	/**
	 * Authorized profile access boundary guarding `ProfileRepository`.
	 *
	 * @var ProfileAccessBoundary
	 */
	private ProfileAccessBoundary $profile_boundary;

	/**
	 * Pluggable SMS OTP delivery provider.
	 *
	 * @var OtpDeliveryProviderInterface
	 */
	private OtpDeliveryProviderInterface $delivery_provider;

	/**
	 * Purpose-separated HMAC fingerprinter.
	 *
	 * @var IdentityFingerprinter
	 */
	private IdentityFingerprinter $fingerprinter;

	/**
	 * Optional plugin settings repository for rate-limit and sandbox configuration.
	 *
	 * @var SettingsRepository|null
	 */
	private ?SettingsRepository $settings_repository;

	/**
	 * Optional security audit service.
	 *
	 * @var AuditService|null
	 */
	private ?AuditService $audit_service;

	/**
	 * UTC clock callback (`fn(): string` returning `Y-m-d H:i:s`).
	 *
	 * @var callable
	 * @phpstan-var callable():string
	 */
	private $clock;

	/**
	 * Site blog ID resolver (`fn(): int`).
	 *
	 * @var callable
	 * @phpstan-var callable():int
	 */
	private $blog_id_resolver;

	/**
	 * Configured OTP code digit length (`4..10`, default `6`).
	 *
	 * @var int
	 */
	private int $code_digits;

	/**
	 * Configured challenge TTL in seconds (`60..300`, default `120`).
	 *
	 * @var int
	 */
	private int $ttl_seconds;

	/**
	 * Configured maximum failed verification attempts (`1..10`, default `5`).
	 *
	 * @var int
	 */
	private int $max_attempts;

	/**
	 * Configured resend cooldown in seconds (`30..300`, default `60`).
	 *
	 * @var int
	 */
	private int $resend_cooldown_seconds;

	/**
	 * Constructor.
	 *
	 * @param OtpChallengeRepository         $challenge_repository    OTP challenge repository.
	 * @param VerificationEvidenceRepository $evidence_repository     Verification evidence repository.
	 * @param ProfileAccessBoundary          $profile_boundary        Authorized profile access boundary.
	 * @param OtpDeliveryProviderInterface   $delivery_provider       SMS OTP delivery provider.
	 * @param IdentityFingerprinter          $fingerprinter           Purpose-separated HMAC fingerprinter.
	 * @param SettingsRepository|null        $settings_repository     Optional settings repository.
	 * @param AuditService|null              $audit_service           Optional security audit service.
	 * @param callable|null                  $clock                   Optional UTC clock (`fn(): string`).
	 * @param callable|null                  $blog_id_resolver        Optional blog ID resolver (`fn(): int`).
	 * @param int                            $code_digits             OTP code length (`4..10`, default `6`).
	 * @param int                            $ttl_seconds             Challenge TTL (`60..300`, default `120`).
	 * @param int                            $max_attempts            Max failed attempts (`1..10`, default `5`).
	 * @param int                            $resend_cooldown_seconds Resend cooldown (`30..300`, default `60`).
	 * @phpstan-param (callable():string)|null $clock
	 * @phpstan-param (callable():int)|null    $blog_id_resolver
	 * @throws ValidationException If policy parameters are outside approved bounds.
	 */
	public function __construct(
		OtpChallengeRepository $challenge_repository,
		VerificationEvidenceRepository $evidence_repository,
		ProfileAccessBoundary $profile_boundary,
		OtpDeliveryProviderInterface $delivery_provider,
		IdentityFingerprinter $fingerprinter,
		?SettingsRepository $settings_repository = null,
		?AuditService $audit_service = null,
		?callable $clock = null,
		?callable $blog_id_resolver = null,
		int $code_digits = OtpChallengePolicy::DEFAULT_CODE_DIGITS,
		int $ttl_seconds = OtpChallengePolicy::DEFAULT_TTL_SECONDS,
		int $max_attempts = OtpChallengePolicy::DEFAULT_MAX_ATTEMPTS,
		int $resend_cooldown_seconds = OtpChallengePolicy::DEFAULT_RESEND_COOLDOWN_SECONDS
	) {
		if (
			$code_digits < OtpChallengePolicy::MIN_CODE_DIGITS
			|| $code_digits > OtpChallengePolicy::MAX_CODE_DIGITS
			|| $ttl_seconds < OtpChallengePolicy::MIN_TTL_SECONDS
			|| $ttl_seconds > OtpChallengePolicy::MAX_TTL_SECONDS
			|| $max_attempts < OtpChallengePolicy::MIN_MAX_ATTEMPTS
			|| $max_attempts > OtpChallengePolicy::MAX_MAX_ATTEMPTS
			|| $resend_cooldown_seconds < OtpChallengePolicy::MIN_RESEND_COOLDOWN_SECONDS
			|| $resend_cooldown_seconds > OtpChallengePolicy::MAX_RESEND_COOLDOWN_SECONDS
		) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OtpChallengeService configuration parameters are outside approved OtpChallengePolicy bounds.'
			);
		}

		$this->challenge_repository    = $challenge_repository;
		$this->evidence_repository     = $evidence_repository;
		$this->profile_boundary        = $profile_boundary;
		$this->delivery_provider       = $delivery_provider;
		$this->fingerprinter           = $fingerprinter;
		$this->settings_repository     = $settings_repository;
		$this->audit_service           = $audit_service;
		$this->clock                   = $clock ?? static fn(): string => gmdate( 'Y-m-d H:i:s' );
		$this->blog_id_resolver        = $blog_id_resolver ?? static function (): int {
			if ( function_exists( 'get_current_blog_id' ) ) {
				return max( 1, (int) get_current_blog_id() );
			}
			return 1;
		};
		$this->code_digits             = $code_digits;
		$this->ttl_seconds             = $ttl_seconds;
		$this->max_attempts            = $max_attempts;
		$this->resend_cooldown_seconds = $resend_cooldown_seconds;
	}

	/**
	 * Issue and dispatch a new SMS OTP challenge for the authenticated user's profile mobile number.
	 *
	 * Execution Flow (Two-Phase Transaction & Trust-Boundary Pattern):
	 * 1. Authorize actor and read masked profile via `ProfileAccessBoundary::get_masked_profile()`.
	 * 2. Verify `$actor_user_id === $target_user_id` and `$profile->mobile_version === $expected_mobile_version`.
	 * 3. Authorize and decrypt the user's mobile number for `PURPOSE_VERIFICATION_DISPATCH` via
	 *    `ProfileAccessBoundary::decrypt_identity()` (which enforces active consent in `wpig_consents`).
	 * 4. If `$requester_ip` is provided, compute purpose-separated `requester_ip_hmac` (`wpig:v1:ip_rate`).
	 * 5. Generate CSPRNG numeric OTP code via `OtpChallengePolicy::generate_code()` wrapped in `SensitiveValue`.
	 * 6. **Phase A (Short DB Transaction + Advisory Lock):**
	 *    Call `OtpChallengeRepository::create_challenge_with_rate_limit()` to evaluate resend cooldown,
	 *    per-user hourly limit, and per-IP hourly limit, supersede any prior `PENDING` challenges, and
	 *    insert the new `PENDING` challenge row with keyed `code_hmac`.
	 *    If rate-limited, wipe all sensitive buffers, record a `RATE_LIMITED` audit event, and return
	 *    a uniform safe `RATE_LIMITED` result without invoking the SMS provider.
	 *    Also create a `PENDING` `otp_send` attempt row in `wpig_verifications`.
	 * 7. **External I/O (NO Database Transaction or Lock Held):**
	 *    Invoke `OtpDeliveryProviderInterface::deliver_otp(OtpDeliveryRequest)` and immediately wipe
	 *    the plaintext OTP and mobile buffers in a `finally` block.
	 * 8. **Phase B (Short DB Transaction):**
	 *    Record the provider outcome on the `wpig_verifications` `otp_send` row (`VERIFIED` if accepted
	 *    by provider, or `UNAVAILABLE`/`REJECTED` on failure).
	 *    If delivery failed or the profile `mobile_version` changed while delivery was in flight,
	 *    safely transition the challenge row to `SUPERSEDED` via `supersede_challenge_if_pending()`
	 *    (ensuring a delivery failure or stale async outcome can never leave a challenge active).
	 *
	 * @param int                        $actor_user_id           Acting WordPress user ID.
	 * @param int                        $target_user_id          Target WordPress user ID (must match `$actor_user_id`).
	 * @param int                        $expected_mobile_version Expected current `mobile_version` (`>= 1`).
	 * @param ConsentRecord|bool         $has_active_consent      Trusted `ConsentRecord` or flag verified against `ConsentRepository`.
	 * @param SensitiveValue|string|null $requester_ip            Optional requester IPv4/IPv6 address for per-IP rate limiting.
	 * @param int|null                   $blog_id                 Optional expected site blog ID.
	 * @param string|null                $correlation_id          Optional UUID v4 correlation ID.
	 * @return array{
	 *   success: bool,
	 *   status: string,
	 *   safe_error_code: string,
	 *   challenge: OtpChallengeRecord|null,
	 *   delivery_result: OtpDeliveryResult|null,
	 *   correlation_id: string
	 * }
	 * @throws AuthorizationException On unauthenticated access, cross-user IDOR, Multisite violation, or missing consent.
	 * @throws ValidationException    On invalid IP or input format.
	 * @throws CryptoException        If encryption or HMAC keys are missing or invalid.
	 * @throws StorageException       On missing profile, version conflict, or database error.
	 */
	public function request_challenge(
		int $actor_user_id,
		int $target_user_id,
		int $expected_mobile_version,
		ConsentRecord|bool $has_active_consent = false,
		#[SensitiveParameter] SensitiveValue|string|null $requester_ip = null,
		?int $blog_id = null,
		?string $correlation_id = null
	): array {
		$active_blog_id = $this->resolve_and_verify_blog_id( $blog_id );
		$corr_id        = $this->resolve_correlation_id( $correlation_id );

		if ( $actor_user_id !== $target_user_id ) {
			$this->record_audit(
				AuditService::EVENT_AUTHORIZATION_DENIED,
				AuditService::OUTCOME_DENIED,
				$actor_user_id,
				$target_user_id,
				array(
					'operation'       => VerificationOperation::OTP_SEND,
					'safe_error_code' => AuthorizationException::CODE_CROSS_USER_FORBIDDEN,
				),
				$corr_id
			);
			AuthorizationException::raise(
				AuthorizationException::CODE_CROSS_USER_FORBIDDEN,
				'Actor cannot request an OTP challenge for another user.'
			);
		}

		// 1. Authorize and load masked profile summary.
		$profile = $this->profile_boundary->get_masked_profile( $actor_user_id, $target_user_id, $active_blog_id );
		if ( null === $profile ) {
			StorageException::raise(
				StorageException::CODE_PROFILE_NOT_FOUND,
				'Identity profile record was not found for OTP challenge request.'
			);
		}

		if ( $profile->mobile_version !== $expected_mobile_version ) {
			StorageException::raise(
				StorageException::CODE_VERSION_CONFLICT,
				'Profile mobile_version changed before OTP challenge creation.'
			);
		}

		if ( null === $profile->mobile_hmac || '' === $profile->mobile_hmac || ! $profile->has_mobile ) {
			StorageException::raise(
				StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
				'Profile does not have a stored encrypted mobile number for OTP verification.'
			);
		}

		// 2. Authorize and decrypt the user's mobile number for PURPOSE_VERIFICATION_DISPATCH (enforces active consent).
		$decrypted_identity = $this->profile_boundary->decrypt_identity(
			$actor_user_id,
			$target_user_id,
			AuthorizationService::PURPOSE_VERIFICATION_DISPATCH,
			$has_active_consent,
			$active_blog_id
		);

		$otp_code         = null;
		$delivery_request = null;

		try {
			$decrypted_mobile = $decrypted_identity->mobile;
			if ( null === $decrypted_mobile ) {
				StorageException::raise(
					StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
					'Decrypted profile mobile number is empty.'
				);
			}

			$requester_ip_hmac = null;
			if ( null !== $requester_ip ) {
				$raw_ip = $requester_ip instanceof SensitiveValue ? $requester_ip->reveal() : $requester_ip;
				if ( '' !== trim( $raw_ip ) ) {
					$requester_ip_hmac = $this->fingerprinter->fingerprint_ip( $requester_ip );
				}
			}

			$settings      = null !== $this->settings_repository
				? $this->settings_repository->get_settings()
				: SettingsRepository::get_default_settings();
			$max_user_hour = (int) $settings['rate_limit_per_user_hour'];
			$max_ip_hour   = (int) $settings['rate_limit_per_ip_hour'];
			$sandbox_mode  = (bool) $settings['sandbox_mode'];
			$provider_slug = $this->delivery_provider->get_provider_slug();

			// 3. Generate CSPRNG numeric OTP code wrapped in SensitiveValue.
			$otp_code = OtpChallengePolicy::generate_code( $this->code_digits );

			// 4. Phase A (Short DB Transaction + Advisory Lock): Rate-limit check + challenge row creation.
			$creation = $this->challenge_repository->create_challenge_with_rate_limit(
				$target_user_id,
				$expected_mobile_version,
				$profile->mobile_hmac,
				$otp_code,
				$requester_ip_hmac,
				$this->ttl_seconds,
				$this->max_attempts,
				$max_user_hour,
				$max_ip_hour,
				$this->resend_cooldown_seconds
			);

			if ( $creation['rate_limited'] || null === $creation['challenge'] ) {
				$this->record_audit(
					AuditService::EVENT_VERIFICATION_ATTEMPTED,
					AuditService::OUTCOME_RATE_LIMITED,
					$actor_user_id,
					$target_user_id,
					array(
						'operation'       => VerificationOperation::OTP_SEND,
						'provider'        => $provider_slug,
						'mobile_version'  => $expected_mobile_version,
						'safe_error_code' => VerificationFailureCategory::RATE_LIMITED,
					),
					$corr_id
				);

				return array(
					'success'         => false,
					'status'          => VerificationFailureCategory::RATE_LIMITED,
					'safe_error_code' => VerificationFailureCategory::RATE_LIMITED,
					'challenge'       => null,
					'delivery_result' => null,
					'correlation_id'  => $corr_id,
				);
			}

			$challenge = $creation['challenge'];

			// Emit audit events for any prior pending challenges that expired or were superseded.
			foreach ( $creation['expired_ids'] as $expired_id ) {
				unset( $expired_id );
				$this->record_audit(
					AuditService::EVENT_VERIFICATION_ATTEMPTED,
					AuditService::OUTCOME_FAILURE,
					$actor_user_id,
					$target_user_id,
					array(
						'operation'       => VerificationOperation::OTP_VERIFY,
						'provider'        => $provider_slug,
						'mobile_version'  => $expected_mobile_version,
						'safe_error_code' => VerificationFailureCategory::OTP_EXPIRED,
					),
					$corr_id
				);
			}

			foreach ( $creation['superseded_ids'] as $superseded_id ) {
				unset( $superseded_id );
				$this->record_audit(
					AuditService::EVENT_VERIFICATION_ATTEMPTED,
					AuditService::OUTCOME_FAILURE,
					$actor_user_id,
					$target_user_id,
					array(
						'operation'       => VerificationOperation::OTP_SEND,
						'provider'        => $provider_slug,
						'mobile_version'  => $expected_mobile_version,
						'safe_error_code' => VerificationFailureCategory::VERSION_SUPERSEDED,
					),
					$corr_id
				);
			}

			// Create a PENDING otp_send attempt row in wpig_verifications (Phase A).
			$idempotency_key = VerificationEvidenceRepository::build_idempotency_key(
				$active_blog_id,
				$target_user_id,
				VerificationOperation::OTP_SEND,
				$profile->identity_version,
				$expected_mobile_version,
				$profile->card_version,
				$profile->mobile_hmac,
				'otp_ch_' . $challenge->id
			);

			$send_attempt = $this->evidence_repository->create_pending_attempt(
				$target_user_id,
				$profile->identity_version,
				$expected_mobile_version,
				$profile->card_version,
				VerificationOperation::OTP_SEND,
				$provider_slug,
				$idempotency_key,
				$profile->mobile_hmac,
				$this->now_utc()
			);

			// Audit: challenge requested.
			$this->record_audit(
				AuditService::EVENT_VERIFICATION_ATTEMPTED,
				AuditService::OUTCOME_SUCCESS,
				$actor_user_id,
				$target_user_id,
				array(
					'operation'        => VerificationOperation::OTP_SEND,
					'provider'         => $provider_slug,
					'identity_version' => $profile->identity_version,
					'mobile_version'   => $expected_mobile_version,
				),
				$corr_id
			);

			// 5. External I/O (NO Database Transaction or Lock Held): Invoke SMS delivery provider.
			$delivery_request = new OtpDeliveryRequest(
				$challenge->id,
				$target_user_id,
				$active_blog_id,
				$expected_mobile_version,
				$decrypted_mobile,
				$otp_code,
				$corr_id,
				$this->ttl_seconds,
				$sandbox_mode
			);

			// Wipe intermediate buffers before external call so only $delivery_request holds the copy during dispatch.
			$otp_code->wipe();
			$decrypted_identity->wipe();

			if ( ! $this->delivery_provider->is_configured() ) {
				$delivery_result = OtpDeliveryResult::failed(
					$provider_slug,
					$corr_id,
					VerificationFailureCategory::PROVIDER_UNAVAILABLE
				);
			} else {
				try {
					$delivery_result = $this->delivery_provider->deliver_otp( $delivery_request );
				} catch ( \Throwable $provider_exception ) {
					unset( $provider_exception );
					// Never propagate raw provider exceptions or messages; fail closed to PROVIDER_UNAVAILABLE.
					$delivery_result = OtpDeliveryResult::failed(
						$provider_slug,
						$corr_id,
						VerificationFailureCategory::PROVIDER_UNAVAILABLE
					);
				}
			}
		} finally {
			if ( $otp_code instanceof SensitiveValue ) {
				$otp_code->wipe();
			}
			if ( $delivery_request instanceof OtpDeliveryRequest ) {
				$delivery_request->wipe();
			}
			$decrypted_identity->wipe();
		}

		// 6. Phase B (Short DB Transaction): Record delivery outcome and check for mid-flight superseding.
		$latest_profile   = $this->profile_boundary->get_masked_profile( $actor_user_id, $target_user_id, $active_blog_id );
		$latest_challenge = $this->challenge_repository->find_by_id( $challenge->id );

		// Guard against late delivery result arriving after a concurrent resend or mobile_version change.
		if (
			null === $latest_profile
			|| $latest_profile->mobile_version !== $expected_mobile_version
			|| null === $latest_challenge
			|| ! $latest_challenge->is_pending()
		) {
			$superseded_challenge = $this->challenge_repository->supersede_challenge_if_pending(
				$challenge->id,
				$target_user_id
			);

			$this->evidence_repository->transition_attempt_state(
				$send_attempt->id,
				$target_user_id,
				VerificationOperation::OTP_SEND,
				VerificationStateMachine::STATE_EXPIRED,
				VerificationFailureCategory::VERSION_SUPERSEDED,
				$delivery_result->http_status,
				$delivery_result->provider_reference,
				$delivery_result->latency_ms,
				null,
				$this->now_utc()
			);

			$this->record_audit(
				AuditService::EVENT_VERIFICATION_ATTEMPTED,
				AuditService::OUTCOME_FAILURE,
				$actor_user_id,
				$target_user_id,
				array(
					'operation'       => VerificationOperation::OTP_SEND,
					'provider'        => $provider_slug,
					'mobile_version'  => $expected_mobile_version,
					'safe_error_code' => VerificationFailureCategory::VERSION_SUPERSEDED,
				),
				$corr_id
			);

			return array(
				'success'         => false,
				'status'          => OtpChallengePolicy::STATE_SUPERSEDED,
				'safe_error_code' => VerificationFailureCategory::VERSION_SUPERSEDED,
				'challenge'       => $superseded_challenge,
				'delivery_result' => $delivery_result,
				'correlation_id'  => $corr_id,
			);
		}

		if ( ! $delivery_result->is_delivered() ) {
			$failure_cat  = $delivery_result->failure_category;
			$target_state = VerificationFailureCategory::to_verification_state( $failure_cat );

			// Delivery failed: deactivate the PENDING challenge immediately so an undelivered challenge cannot be left open.
			$superseded_challenge = $this->challenge_repository->supersede_challenge_if_pending(
				$challenge->id,
				$target_user_id
			);

			$this->evidence_repository->transition_attempt_state(
				$send_attempt->id,
				$target_user_id,
				VerificationOperation::OTP_SEND,
				$target_state,
				$failure_cat,
				$delivery_result->http_status,
				$delivery_result->provider_reference,
				$delivery_result->latency_ms,
				null,
				$this->now_utc()
			);

			$audit_outcome = VerificationStateMachine::STATE_UNAVAILABLE === $target_state
				? AuditService::OUTCOME_UNAVAILABLE
				: AuditService::OUTCOME_FAILURE;

			$this->record_audit(
				AuditService::EVENT_VERIFICATION_ATTEMPTED,
				$audit_outcome,
				$actor_user_id,
				$target_user_id,
				array(
					'operation'       => VerificationOperation::OTP_SEND,
					'provider'        => $provider_slug,
					'mobile_version'  => $expected_mobile_version,
					'safe_error_code' => $failure_cat,
				),
				$corr_id
			);

			return array(
				'success'         => false,
				'status'          => OtpDeliveryResult::STATUS_FAILED,
				'safe_error_code' => $failure_cat,
				'challenge'       => $superseded_challenge,
				'delivery_result' => $delivery_result,
				'correlation_id'  => $corr_id,
			);
		}

		// Delivery accepted by SMS provider: transition otp_send attempt row to VERIFIED.
		// Note: otp_send VERIFIED means only that the SMS dispatch succeeded; challenge row remains PENDING
		// and mobile_verified_at remains NULL until the user submits the valid OTP code to verify_challenge().
		$this->evidence_repository->transition_attempt_state(
			$send_attempt->id,
			$target_user_id,
			VerificationOperation::OTP_SEND,
			VerificationStateMachine::STATE_VERIFIED,
			null,
			$delivery_result->http_status,
			$delivery_result->provider_reference,
			$delivery_result->latency_ms,
			$challenge->expires_at,
			$this->now_utc()
		);

		$this->record_audit(
			AuditService::EVENT_VERIFICATION_ATTEMPTED,
			AuditService::OUTCOME_SUCCESS,
			$actor_user_id,
			$target_user_id,
			array(
				'operation'        => VerificationOperation::OTP_SEND,
				'provider'         => $provider_slug,
				'identity_version' => $profile->identity_version,
				'mobile_version'   => $expected_mobile_version,
			),
			$corr_id
		);

		return array(
			'success'         => true,
			'status'          => OtpChallengePolicy::STATE_PENDING,
			'safe_error_code' => VerificationFailureCategory::NONE,
			'challenge'       => $latest_challenge,
			'delivery_result' => $delivery_result,
			'correlation_id'  => $corr_id,
		);
	}

	/**
	 * Verify a user-submitted OTP code against a specific `wpig_otp_challenges` challenge row
	 * and atomically record `mobile_verified_at` on the user's profile upon success.
	 *
	 * Security & Concurrency Invariants (Sections 4, 6, 7, 8, 9):
	 * - Enforces authenticated self-ownership (`$actor_user_id === $target_user_id`), active site
	 *   `blog_id`, and active user consent in `wpig_consents`.
	 * - Executes challenge verification (`SELECT ... FOR UPDATE` on `wpig_otp_challenges`) and
	 *   profile `mobile_verified_at` update (`SELECT ... FOR UPDATE` on `wpig_profiles`) inside a
	 *   SINGLE database transaction so there is zero race window between consuming the OTP challenge
	 *   and recording `mobile_verified_at` for `$expected_mobile_version`.
	 * - If `record_own_mobile_verified()` throws (e.g., because `mobile_version` changed concurrently
	 *   or the database update failed), the outer transaction rolls back the challenge consumption
	 *   cleanly (or marks the challenge `SUPERSEDED` when `mobile_version` rotated).
	 * - Never establishes national-code ownership, Shahkar verification, or `BOUND` identity binding.
	 * - Always wipes `$submitted_code` if passed as a `SensitiveValue`.
	 *
	 * @param int                   $actor_user_id           Acting WordPress user ID.
	 * @param int                   $target_user_id          Target WordPress user ID (must match `$actor_user_id`).
	 * @param int                   $challenge_id            Challenge primary key ID (`>= 1`).
	 * @param int                   $expected_mobile_version Expected current profile `mobile_version` (`>= 1`).
	 * @param SensitiveValue|string $submitted_code          User-submitted OTP code.
	 * @param ConsentRecord|bool    $has_active_consent      Trusted `ConsentRecord` or flag verified against `ConsentRepository`.
	 * @param int|null              $blog_id                 Optional expected site blog ID.
	 * @param string|null           $correlation_id          Optional UUID v4 correlation ID.
	 * @return array{
	 *   verified: bool,
	 *   outcome: string,
	 *   safe_error_code: string,
	 *   challenge: OtpChallengeRecord|null,
	 *   profile: ProfileRecord|null,
	 *   correlation_id: string
	 * }
	 * @throws AuthorizationException On unauthenticated access, cross-user IDOR, Multisite violation, or missing consent.
	 * @throws ValidationException    If `$challenge_id < 1`.
	 * @throws CryptoException        If the challenge's HMAC key is missing or invalid.
	 * @throws StorageException       On missing profile or database failure.
	 */
	public function verify_challenge(
		int $actor_user_id,
		int $target_user_id,
		int $challenge_id,
		int $expected_mobile_version,
		#[SensitiveParameter] SensitiveValue|string $submitted_code,
		ConsentRecord|bool $has_active_consent = false,
		?int $blog_id = null,
		?string $correlation_id = null
	): array {
		$active_blog_id = $this->resolve_and_verify_blog_id( $blog_id );
		$corr_id        = $this->resolve_correlation_id( $correlation_id );
		$provider_slug  = $this->delivery_provider->get_provider_slug();

		try {
			if ( $actor_user_id !== $target_user_id ) {
				$this->record_audit(
					AuditService::EVENT_AUTHORIZATION_DENIED,
					AuditService::OUTCOME_DENIED,
					$actor_user_id,
					$target_user_id,
					array(
						'operation'       => VerificationOperation::OTP_VERIFY,
						'safe_error_code' => AuthorizationException::CODE_CROSS_USER_FORBIDDEN,
					),
					$corr_id
				);
				AuthorizationException::raise(
					AuthorizationException::CODE_CROSS_USER_FORBIDDEN,
					'Actor cannot verify an OTP challenge for another user.'
				);
			}

			$profile = $this->profile_boundary->get_masked_profile( $actor_user_id, $target_user_id, $active_blog_id );
			if ( null === $profile ) {
				StorageException::raise(
					StorageException::CODE_PROFILE_NOT_FOUND,
					'Identity profile record was not found for OTP verification.'
				);
			}

			if ( null === $profile->mobile_hmac || '' === $profile->mobile_hmac || ! $profile->has_mobile ) {
				StorageException::raise(
					StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
					'Profile does not have a stored encrypted mobile number for OTP verification.'
				);
			}

			$now_utc = $this->now_utc();

			// If the profile's mobile_version has already moved past $expected_mobile_version,
			// supersede any pending challenges for older versions and return VERSION_SUPERSEDED.
			if ( $profile->mobile_version !== $expected_mobile_version ) {
				$superseded = $this->challenge_repository->supersede_challenge_if_pending(
					$challenge_id,
					$target_user_id
				);

				$this->record_audit(
					AuditService::EVENT_VERIFICATION_ATTEMPTED,
					AuditService::OUTCOME_FAILURE,
					$actor_user_id,
					$target_user_id,
					array(
						'operation'       => VerificationOperation::OTP_VERIFY,
						'provider'        => $provider_slug,
						'mobile_version'  => $expected_mobile_version,
						'safe_error_code' => VerificationFailureCategory::VERSION_SUPERSEDED,
					),
					$corr_id
				);

				return array(
					'verified'        => false,
					'outcome'         => 'VERSION_SUPERSEDED',
					'safe_error_code' => VerificationFailureCategory::VERSION_SUPERSEDED,
					'challenge'       => $superseded,
					'profile'         => $profile,
					'correlation_id'  => $corr_id,
				);
			}

			// Execute OTP challenge verification + profile mobile_verified_at update atomically inside one transaction.
			// P02-B Security Regression (Section 11): Verify that OtpChallengeRepository and ProfileAccessBoundary
			// share the exact same wpdb connection so DatabaseTransactionManager owns a single atomic transaction.
			DatabaseTransactionManager::assert_same_connection(
				$this->challenge_repository->get_wpdb(),
				$this->profile_boundary->get_wpdb()
			);

			$tx_result = $this->challenge_repository->run_in_transaction(
				function () use (
					$actor_user_id,
					$target_user_id,
					$challenge_id,
					$expected_mobile_version,
					$profile,
					$submitted_code,
					$has_active_consent,
					$active_blog_id,
					$now_utc
				): array {
					$verification = $this->challenge_repository->verify_and_consume_or_record_failure(
						$challenge_id,
						$target_user_id,
						$expected_mobile_version,
						(string) $profile->mobile_hmac,
						$submitted_code,
						$now_utc
					);

					if ( 'VERIFIED' !== $verification['outcome'] || null === $verification['challenge'] ) {
						return array(
							'verified'         => false,
							'outcome'          => $verification['outcome'],
							'failure_category' => $verification['failure_category'],
							'challenge'        => $verification['challenge'],
							'profile'          => null,
						);
					}

					// Challenge was CONSUMED: atomically record mobile_verified_at via ProfileAccessBoundary
					// inside the same transaction. If mobile_version changed concurrently or consent was revoked,
					// this throws StorageException / AuthorizationException and rolls back the CONSUMED state!
					$updated_profile = $this->profile_boundary->record_own_mobile_verified(
						$actor_user_id,
						$target_user_id,
						$expected_mobile_version,
						$verification['challenge'],
						$has_active_consent,
						$active_blog_id
					);

					return array(
						'verified'         => true,
						'outcome'          => 'VERIFIED',
						'failure_category' => VerificationFailureCategory::NONE,
						'challenge'        => $verification['challenge'],
						'profile'          => $updated_profile,
					);
				}
			);
		} finally {
			if ( $submitted_code instanceof SensitiveValue ) {
				$submitted_code->wipe();
			}
		}

		if ( $tx_result['verified'] ) {
			// Record authoritative otp_verify evidence row in wpig_verifications.
			$verify_idem = VerificationEvidenceRepository::build_idempotency_key(
				$active_blog_id,
				$target_user_id,
				VerificationOperation::OTP_VERIFY,
				$tx_result['profile']->identity_version,
				$expected_mobile_version,
				$tx_result['profile']->card_version,
				(string) $profile->mobile_hmac,
				'otp_verified_ch_' . $tx_result['challenge']->id
			);

			$pending_verify = $this->evidence_repository->create_pending_attempt(
				$target_user_id,
				$tx_result['profile']->identity_version,
				$expected_mobile_version,
				$tx_result['profile']->card_version,
				VerificationOperation::OTP_VERIFY,
				$provider_slug,
				$verify_idem,
				(string) $profile->mobile_hmac,
				$now_utc
			);

			$this->evidence_repository->transition_attempt_state(
				$pending_verify->id,
				$target_user_id,
				VerificationOperation::OTP_VERIFY,
				VerificationStateMachine::STATE_VERIFIED,
				null,
				200,
				'otp_ch_' . $tx_result['challenge']->id,
				0,
				null,
				$now_utc
			);

			$this->record_audit(
				AuditService::EVENT_VERIFICATION_ATTEMPTED,
				AuditService::OUTCOME_SUCCESS,
				$actor_user_id,
				$target_user_id,
				array(
					'operation'        => VerificationOperation::OTP_VERIFY,
					'provider'         => $provider_slug,
					'identity_version' => $tx_result['profile']->identity_version,
					'mobile_version'   => $expected_mobile_version,
				),
				$corr_id
			);

			return array(
				'verified'        => true,
				'outcome'         => 'VERIFIED',
				'safe_error_code' => VerificationFailureCategory::NONE,
				'challenge'       => $tx_result['challenge'],
				'profile'         => $tx_result['profile'],
				'correlation_id'  => $corr_id,
			);
		}

		// Record safe audit event for verification failure (expired, locked, invalid code, replayed, superseded).
		$failure_code = $tx_result['failure_category'];
		$this->record_audit(
			AuditService::EVENT_VERIFICATION_ATTEMPTED,
			AuditService::OUTCOME_FAILURE,
			$actor_user_id,
			$target_user_id,
			array(
				'operation'       => VerificationOperation::OTP_VERIFY,
				'provider'        => $provider_slug,
				'mobile_version'  => $expected_mobile_version,
				'safe_error_code' => $failure_code,
			),
			$corr_id
		);

		return array(
			'verified'        => false,
			'outcome'         => $tx_result['outcome'],
			'safe_error_code' => $failure_code,
			'challenge'       => $tx_result['challenge'],
			'profile'         => null,
			'correlation_id'  => $corr_id,
		);
	}

	/**
	 * Resolve and verify active site `blog_id`.
	 *
	 * @param int|null $expected_blog_id Optional caller-expected blog ID.
	 * @return int Active site blog ID (`>= 1`).
	 * @throws AuthorizationException If `$expected_blog_id` does not match the active site blog ID.
	 */
	private function resolve_and_verify_blog_id( ?int $expected_blog_id ): int {
		$active_blog_id = max( 1, (int) ( $this->blog_id_resolver )() );
		if ( null !== $expected_blog_id && $expected_blog_id !== $active_blog_id ) {
			AuthorizationException::raise(
				AuthorizationException::CODE_MULTISITE_FORBIDDEN,
				'OTP challenge operation cannot cross Multisite blog boundaries.'
			);
		}
		return $active_blog_id;
	}

	/**
	 * Resolve or generate a canonical UUID v4 correlation ID.
	 *
	 * @param string|null $correlation_id Optional correlation ID.
	 */
	private function resolve_correlation_id( ?string $correlation_id ): string {
		if ( null !== $correlation_id && '' !== trim( $correlation_id ) ) {
			$clean = strtolower( trim( $correlation_id ) );
			if ( 1 === preg_match( AuditService::UUID_V4_PATTERN, $clean ) ) {
				return $clean;
			}
		}
		return AuditService::generate_correlation_id();
	}

	/**
	 * Return current UTC timestamp (`Y-m-d H:i:s`).
	 */
	private function now_utc(): string {
		return (string) ( $this->clock )();
	}

	/**
	 * Emit a safe security audit event when `$this->audit_service` is configured.
	 *
	 * @param string              $event_type     Event type constant from `AuditService`.
	 * @param string              $outcome        Outcome constant from `AuditService`.
	 * @param int|null            $actor_user_id  Acting WordPress user ID.
	 * @param int|null            $target_user_id Target WordPress user ID.
	 * @param array<string,mixed> $metadata       Allowlisted metadata map.
	 * @param string              $correlation_id UUID v4 correlation ID.
	 */
	private function record_audit(
		string $event_type,
		string $outcome,
		?int $actor_user_id,
		?int $target_user_id,
		array $metadata,
		string $correlation_id
	): void {
		if ( null === $this->audit_service ) {
			return;
		}

		$this->audit_service->record(
			$event_type,
			$outcome,
			$actor_user_id > 0 ? $actor_user_id : null,
			$target_user_id > 0 ? $target_user_id : null,
			$metadata,
			$correlation_id,
			$this->now_utc()
		);
	}
}
