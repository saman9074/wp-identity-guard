<?php
/**
 * Server-side provider credential resolver supporting K1 (`wp-config.php` constants) and K2 (environment variables).
 *
 * @package WPIG\Providers
 */

declare(strict_types=1);

namespace WPIG\Providers;

use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;

/**
 * Resolves and validates external identity/SMS provider authentication tokens
 * strictly from server-side configuration (`wp-config.php` constants or environment variables)
 * (Phase P02-C — Section 5).
 *
 * Security Invariants (DS-1, DS-4, D10):
 * - Never reads provider credentials from `wp_options`, database tables, or client input.
 * - Never derives credentials from WordPress salts (`AUTH_KEY`, `SECURE_AUTH_KEY`, etc.).
 * - Never exposes raw credentials in `__debugInfo()`, `__toString()`, exceptions, or audit logs.
 * - Wraps resolved tokens in `SensitiveValue` and wipes intermediate buffers via `sodium_memzero()`.
 * - Forbids PHP serialization (`__serialize()` / `__unserialize()`).
 * - Fails closed (`get_bearer_token()` returns `null` / `has_valid_token()` returns `false`)
 *   when a token is missing, empty, too short (`< 16` chars), contains control/whitespace characters,
 *   or matches a known WordPress salt constant.
 */
final class ProviderCredentialResolver {

	/**
	 * Canonical provider slugs.
	 */
	public const PROVIDER_API_IR = 'api_ir';
	public const PROVIDER_ZOHAL  = 'zohal';

	/**
	 * Server-side constant / environment variable names for provider Bearer tokens (`K1` / `K2`).
	 */
	public const CONST_API_IR_TOKEN = 'WPIG_API_IR_TOKEN';
	public const CONST_ZOHAL_TOKEN  = 'WPIG_ZOHAL_TOKEN';

	/**
	 * Minimum and maximum allowed Bearer token lengths.
	 */
	public const MIN_TOKEN_LENGTH = 16;
	public const MAX_TOKEN_LENGTH = 512;

	/**
	 * Regex for safe printable ASCII token characters (no whitespace, control chars, or quotes).
	 */
	public const TOKEN_FORMAT_PATTERN = '/^[\x21-\x7E]{16,512}$/';

	/**
	 * Map of `provider_slug => constant/env name`.
	 *
	 * @var array<string,string>
	 */
	private const PROVIDER_TOKEN_KEYS = array(
		self::PROVIDER_API_IR => self::CONST_API_IR_TOKEN,
		self::PROVIDER_ZOHAL  => self::CONST_ZOHAL_TOKEN,
	);

	/**
	 * WordPress salt constant names that must NEVER be accepted as provider credentials.
	 *
	 * @var list<string>
	 */
	private const FORBIDDEN_WP_SALT_CONSTANTS = array(
		'AUTH_KEY',
		'SECURE_AUTH_KEY',
		'LOGGED_IN_KEY',
		'NONCE_KEY',
		'AUTH_SALT',
		'SECURE_AUTH_SALT',
		'LOGGED_IN_SALT',
		'NONCE_SALT',
	);

	/**
	 * Constant reader callback (`fn(string $name): mixed`).
	 *
	 * @var callable
	 * @phpstan-var callable(string):mixed
	 */
	private $const_reader;

	/**
	 * Environment variable reader callback (`fn(string $name): string|false`).
	 *
	 * @var callable
	 * @phpstan-var callable(string):(string|false)
	 */
	private $env_reader;

	/**
	 * Constructor.
	 *
	 * @param callable|null $const_reader Optional constant lookup override for deterministic unit testing.
	 * @param callable|null $env_reader   Optional environment lookup override for deterministic unit testing.
	 * @phpstan-param (callable(string):mixed)|null          $const_reader
	 * @phpstan-param (callable(string):(string|false))|null $env_reader
	 */
	public function __construct(
		?callable $const_reader = null,
		?callable $env_reader = null
	) {
		$this->const_reader = $const_reader ?? static function ( string $name ): mixed {
			if ( ! defined( $name ) ) {
				return null;
			}
			return constant( $name );
		};

		$this->env_reader = $env_reader ?? static function ( string $name ): string|false {
			return getenv( $name );
		};
	}

	/**
	 * Check whether a valid, non-empty, non-salt Bearer token is configured for `$provider_slug`.
	 *
	 * @param string $provider_slug Provider slug (`'api_ir'` or `'zohal'`).
	 */
	public function has_valid_token( string $provider_slug ): bool {
		$token = $this->get_bearer_token( $provider_slug );
		if ( null === $token ) {
			return false;
		}
		$token->wipe();
		return true;
	}

	/**
	 * Resolve the configured Bearer token for `$provider_slug` wrapped in a fresh `SensitiveValue`,
	 * or return `null` if unconfigured or invalid.
	 *
	 * Note: The caller is responsible for calling `$token->wipe()` in a `finally` block after use.
	 *
	 * @param string $provider_slug Provider slug (`'api_ir'` or `'zohal'`).
	 * @return SensitiveValue|null
	 */
	public function get_bearer_token( string $provider_slug ): ?SensitiveValue {
		$slug = strtolower( trim( $provider_slug ) );
		if ( ! isset( self::PROVIDER_TOKEN_KEYS[ $slug ] ) ) {
			return null;
		}

		$key_name = self::PROVIDER_TOKEN_KEYS[ $slug ];
		$raw      = $this->read_raw_secret( $key_name );
		if ( null === $raw ) {
			return null;
		}

		$normalized = null;
		try {
			$normalized = trim( $raw );
			// Strip an accidental leading "Bearer " prefix if an operator included it in the constant.
			if ( 0 === stripos( $normalized, 'Bearer ' ) ) {
				$normalized = trim( substr( $normalized, 7 ) );
			}

			if (
				strlen( $normalized ) < self::MIN_TOKEN_LENGTH
				|| strlen( $normalized ) > self::MAX_TOKEN_LENGTH
				|| 1 !== preg_match( self::TOKEN_FORMAT_PATTERN, $normalized )
				|| $this->matches_any_wordpress_salt( $normalized )
			) {
				return null;
			}

			return new SensitiveValue( $normalized );
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $raw );
				if ( is_string( $normalized ) ) {
					sodium_memzero( $normalized );
				}
			}
		}
	}

	/**
	 * Return safe, non-sensitive readiness metadata for admin diagnostics (never exposes token values).
	 *
	 * @param string $provider_slug Provider slug (`'api_ir'` or `'zohal'`).
	 * @return array{provider_slug:string,credential_constant:string|null,is_configured:bool}
	 */
	public function get_safe_status( string $provider_slug ): array {
		$slug = strtolower( trim( $provider_slug ) );
		return array(
			'provider_slug'       => $slug,
			'credential_constant' => self::PROVIDER_TOKEN_KEYS[ $slug ] ?? null,
			'is_configured'       => $this->has_valid_token( $slug ),
		);
	}

	/**
	 * Read a raw secret string from `K1` (PHP constant) or `K2` (environment variable).
	 *
	 * @param string $key_name Constant / environment variable name.
	 */
	private function read_raw_secret( string $key_name ): ?string {
		$const_val = ( $this->const_reader )( $key_name );
		if ( is_string( $const_val ) && '' !== trim( $const_val ) ) {
			return $const_val;
		}

		$env_val = ( $this->env_reader )( $key_name );
		if ( is_string( $env_val ) && '' !== trim( $env_val ) ) {
			return $env_val;
		}

		return null;
	}

	/**
	 * Check whether a candidate token matches any configured WordPress salt constant (`DS-1`).
	 *
	 * @param string $candidate_token Normalized candidate token.
	 */
	private function matches_any_wordpress_salt( string $candidate_token ): bool {
		foreach ( self::FORBIDDEN_WP_SALT_CONSTANTS as $salt_name ) {
			$salt_val = ( $this->const_reader )( $salt_name );
			if ( is_string( $salt_val ) && '' !== trim( $salt_val ) ) {
				if ( hash_equals( trim( $salt_val ), $candidate_token ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Redact accidental string conversion.
	 */
	public function __toString(): string {
		return SensitiveValue::REDACTED;
	}

	/**
	 * Redact debug output.
	 *
	 * @return array<string,bool>
	 */
	public function __debugInfo(): array {
		return array(
			'api_ir_configured' => $this->has_valid_token( self::PROVIDER_API_IR ),
			'zohal_configured'  => $this->has_valid_token( self::PROVIDER_ZOHAL ),
		);
	}

	/**
	 * Forbid PHP serialization.
	 *
	 * @throws ValidationException Always thrown.
	 */
	public function __serialize(): array {
		ValidationException::raise(
			ValidationException::CODE_INVALID_SETTING,
			'Serialization of ProviderCredentialResolver is prohibited.'
		);
	}

	/**
	 * Forbid PHP unserialization.
	 *
	 * @param array<string,mixed> $data Serialized payload.
	 * @throws ValidationException Always thrown.
	 */
	public function __unserialize( array $data ): void {
		unset( $data );
		ValidationException::raise(
			ValidationException::CODE_INVALID_SETTING,
			'Unserialization of ProviderCredentialResolver is prohibited.'
		);
	}
}
