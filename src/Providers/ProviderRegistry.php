<?php
/**
 * Provider adapter registry and configuration resolver (`ProviderRegistry`).
 *
 * @package WPIG\Providers
 */

declare(strict_types=1);

namespace WPIG\Providers;

use WPIG\Admin\ReadinessStatus;
use WPIG\Admin\SettingsRepository;
use WPIG\Contracts\OtpDeliveryProviderInterface;
use WPIG\Contracts\ShahkarProviderInterface;
use WPIG\Providers\Iran\ApiIrShahkarAdapter;
use WPIG\Providers\Iran\ApiIrSmsOtpAdapter;
use WPIG\Providers\Iran\ZohalShahkarAdapter;

/**
 * Integrates provider selection (`SettingsRepository`) with server-side credential resolution
 * (`ProviderCredentialResolver`) and concrete Iranian provider adapters (Phase P02-C — Section 9).
 *
 * Security & Configuration Invariants:
 * - Preserves existing `SettingsRepository` schema and default provider (`'none'`).
 * - Missing provider credentials fail closed (`is_configured() === false` / `ReadinessStatus::ACTION_REQUIRED`).
 * - Unimplemented capabilities (e.g., Zohal SMS OTP delivery, which does not exist in `zohal-api-1.json`)
 *   are reported truthfully as `ReadinessStatus::NOT_IMPLEMENTED` and `resolve_active_otp_provider()`
 *   returns `null` when `'zohal'` or `'none'` is selected without an SMS provider override.
 * - Never marks live provider connectivity as `true` without authorized live staging verification.
 * - Keeps sandbox and production behavior explicitly separated (`$allow_live_calls_in_sandbox = false` by default).
 */
final class ProviderRegistry {

	/**
	 * Settings repository.
	 *
	 * @var SettingsRepository
	 */
	private SettingsRepository $settings_repository;

	/**
	 * Server-side provider credential resolver.
	 *
	 * @var ProviderCredentialResolver
	 */
	private ProviderCredentialResolver $credential_resolver;

	/**
	 * Shared hardened WordPress HTTP transport client.
	 *
	 * @var SecureHttpClient
	 */
	private SecureHttpClient $http_client;

	/**
	 * Whether live HTTP calls are permitted when `sandbox_mode` is true (default `false`).
	 *
	 * @var bool
	 */
	private bool $allow_live_calls_in_sandbox;

	/**
	 * Constructor.
	 *
	 * @param SettingsRepository|null         $settings_repository         Optional settings repository.
	 * @param ProviderCredentialResolver|null $credential_resolver         Optional credential resolver.
	 * @param SecureHttpClient|null           $http_client                 Optional HTTP transport client.
	 * @param bool                            $allow_live_calls_in_sandbox Allow live calls when sandbox_mode is enabled (default false).
	 */
	public function __construct(
		?SettingsRepository $settings_repository = null,
		?ProviderCredentialResolver $credential_resolver = null,
		?SecureHttpClient $http_client = null,
		bool $allow_live_calls_in_sandbox = false
	) {
		$this->settings_repository         = $settings_repository ?? new SettingsRepository();
		$this->credential_resolver         = $credential_resolver ?? new ProviderCredentialResolver();
		$this->http_client                 = $http_client ?? new SecureHttpClient();
		$this->allow_live_calls_in_sandbox = $allow_live_calls_in_sandbox;
	}

	/**
	 * Resolve a `ShahkarProviderInterface` adapter for the requested provider slug (or the configured `default_provider`).
	 *
	 * Returns `null` when the provider is `'none'` or unsupported.
	 *
	 * @param string|null $provider_slug     Optional explicit provider slug (`'api_ir'` or `'zohal'`); defaults to `default_provider`.
	 * @param bool        $use_api_ir_lite   Whether to use `/api/sw1/ShahkarLite` when resolving `api_ir`.
	 * @param int         $max_retries       Bounded idempotent retries (`0..2`, default `0`).
	 * @return ShahkarProviderInterface|null
	 */
	public function resolve_shahkar_provider(
		?string $provider_slug = null,
		bool $use_api_ir_lite = false,
		int $max_retries = 0
	): ?ShahkarProviderInterface {
		$slug = null !== $provider_slug
			? strtolower( trim( $provider_slug ) )
			: $this->settings_repository->get_settings()['default_provider'];

		if ( ProviderCredentialResolver::PROVIDER_API_IR === $slug ) {
			return new ApiIrShahkarAdapter(
				$this->http_client,
				$this->credential_resolver,
				$use_api_ir_lite,
				$this->allow_live_calls_in_sandbox,
				$max_retries
			);
		}

		if ( ProviderCredentialResolver::PROVIDER_ZOHAL === $slug ) {
			return new ZohalShahkarAdapter(
				$this->http_client,
				$this->credential_resolver,
				$this->allow_live_calls_in_sandbox,
				$max_retries
			);
		}

		return null;
	}

	/**
	 * Resolve an `OtpDeliveryProviderInterface` adapter for the requested provider slug (or the configured `default_provider`).
	 *
	 * Returns `null` when the provider is `'none'`, `'zohal'` (Zohal has no SMS OTP endpoint in its verified OpenAPI contract;
	 * only `/api/v0/services/inquiry/voice_otp` exists), or unsupported.
	 *
	 * @param string|null $provider_slug Optional explicit provider slug (`'api_ir'`); defaults to `default_provider`.
	 * @param int         $template_id   API.ir SMS template ID (`0..4`, default `1`).
	 * @return OtpDeliveryProviderInterface|null
	 */
	public function resolve_otp_delivery_provider(
		?string $provider_slug = null,
		int $template_id = ApiIrSmsOtpAdapter::DEFAULT_TEMPLATE_ID
	): ?OtpDeliveryProviderInterface {
		$slug = null !== $provider_slug
			? strtolower( trim( $provider_slug ) )
			: $this->settings_repository->get_settings()['default_provider'];

		if ( ProviderCredentialResolver::PROVIDER_API_IR === $slug ) {
			return new ApiIrSmsOtpAdapter(
				$this->http_client,
				$this->credential_resolver,
				$template_id,
				$this->allow_live_calls_in_sandbox
			);
		}

		return null;
	}

	/**
	 * Compute safe, non-sensitive capability and readiness diagnostics for all supported providers.
	 *
	 * Never marks an unconfigured or unimplemented provider capability as `READY`, and never claims
	 * live connectivity without authorized staging validation.
	 *
	 * @return array{
	 *   default_provider: string,
	 *   sandbox_mode: bool,
	 *   live_calls_allowed_in_sandbox: bool,
	 *   active_shahkar_ready: bool,
	 *   active_sms_otp_ready: bool,
	 *   providers: array<string,array{
	 *     slug: string,
	 *     name: string,
	 *     credential_configured: bool,
	 *     shahkar_supported: bool,
	 *     shahkar_status: string,
	 *     sms_otp_supported: bool,
	 *     sms_otp_status: string,
	 *     live_connectivity_verified: bool
	 *   }>
	 * }
	 */
	public function get_readiness_matrix(): array {
		$settings         = $this->settings_repository->get_settings();
		$default_provider = $settings['default_provider'];
		$sandbox_mode     = $settings['sandbox_mode'];

		$api_ir_cred = $this->credential_resolver->has_valid_token( ProviderCredentialResolver::PROVIDER_API_IR );
		$zohal_cred  = $this->credential_resolver->has_valid_token( ProviderCredentialResolver::PROVIDER_ZOHAL );

		$api_ir_status = $api_ir_cred ? ReadinessStatus::READY : ReadinessStatus::ACTION_REQUIRED;
		$zohal_shahkar = $zohal_cred ? ReadinessStatus::READY : ReadinessStatus::ACTION_REQUIRED;

		$providers = array(
			ProviderCredentialResolver::PROVIDER_API_IR => array(
				'slug'                       => ProviderCredentialResolver::PROVIDER_API_IR,
				'name'                       => 'API.ir',
				'credential_configured'      => $api_ir_cred,
				'shahkar_supported'          => true,
				'shahkar_status'             => $api_ir_status,
				'sms_otp_supported'          => true,
				'sms_otp_status'             => $api_ir_status,
				'live_connectivity_verified' => false,
			),
			ProviderCredentialResolver::PROVIDER_ZOHAL  => array(
				'slug'                       => ProviderCredentialResolver::PROVIDER_ZOHAL,
				'name'                       => 'Zohal',
				'credential_configured'      => $zohal_cred,
				'shahkar_supported'          => true,
				'shahkar_status'             => $zohal_shahkar,
				'sms_otp_supported'          => false,
				'sms_otp_status'             => ReadinessStatus::NOT_IMPLEMENTED,
				'live_connectivity_verified' => false,
			),
		);

		$active_shahkar_ready = isset( $providers[ $default_provider ] )
			&& ReadinessStatus::READY === $providers[ $default_provider ]['shahkar_status']
			&& ( ! $sandbox_mode || $this->allow_live_calls_in_sandbox );

		$active_sms_otp_ready = isset( $providers[ $default_provider ] )
			&& ReadinessStatus::READY === $providers[ $default_provider ]['sms_otp_status']
			&& ( ! $sandbox_mode || $this->allow_live_calls_in_sandbox );

		return array(
			'default_provider'              => $default_provider,
			'sandbox_mode'                  => $sandbox_mode,
			'live_calls_allowed_in_sandbox' => $this->allow_live_calls_in_sandbox,
			'active_shahkar_ready'          => $active_shahkar_ready,
			'active_sms_otp_ready'          => $active_sms_otp_ready,
			'providers'                     => $providers,
		);
	}
}
