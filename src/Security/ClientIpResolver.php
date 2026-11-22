<?php
/**
 * Safe client IP address resolver with spoof-resistant proxy trust boundary (`ClientIpResolver`).
 *
 * @package WPIG\Security
 */

declare(strict_types=1);

namespace WPIG\Security;

/**
 * Resolves and canonicalizes the client IPv4/IPv6 address for rate-limiting (`wpig:v1:ip_rate`)
 * without trusting spoofable client-supplied forwarding headers (Phase P02-C — Section 11).
 *
 * Security Invariants:
 * - By default, ONLY `REMOTE_ADDR` (the direct TCP peer address seen by the web server/PHP SAPI)
 *   is trusted.
 * - Unverified client-controlled headers (`X-Forwarded-For`, `X-Real-IP`, `Client-IP`,
 *   `CF-Connecting-IP`, `True-Client-IP`, `X-Cluster-Client-IP`, `Forwarded`) are NEVER
 *   trusted when `REMOTE_ADDR` is not in an explicitly configured `$trusted_proxy_ips` allowlist.
 * - Even when a narrow `$trusted_proxy_ips` list is explicitly configured and `REMOTE_ADDR`
 *   matches a trusted reverse proxy, the resolver parses `X-Forwarded-For` from **right to left**
 *   (the hops appended by trusted infrastructure) rather than taking the leftmost client-spoofed
 *   entry, returning the first non-trusted-proxy valid IP literal from the right.
 * - Canonicalizes the resolved IP via `IdentityFingerprinter::normalize_ip()` and wraps it
 *   in `SensitiveValue` so raw client IP addresses are not leaked in debug dumps or logs.
 */
final class ClientIpResolver {

	/**
	 * Explicit allowlist of trusted reverse-proxy canonical IPv4/IPv6 literals (empty by default).
	 *
	 * @var list<string>
	 */
	private array $trusted_proxy_ips;

	/**
	 * Constructor.
	 *
	 * @param array<int,string> $trusted_proxy_ips Optional explicit list of trusted reverse-proxy IP literals (default empty = trust `REMOTE_ADDR` only).
	 * @throws ValidationException If any configured trusted proxy IP is not a valid IPv4 or IPv6 literal.
	 */
	public function __construct( array $trusted_proxy_ips = array() ) {
		$normalized_proxies = array();
		foreach ( $trusted_proxy_ips as $proxy_ip ) {
			if ( '' === trim( $proxy_ip ) ) {
				ValidationException::raise(
					ValidationException::CODE_INVALID_IP_ADDRESS,
					'Trusted proxy IP entry must be a non-empty IPv4 or IPv6 literal.'
				);
			}
			$canonical = IdentityFingerprinter::normalize_ip( $proxy_ip );
			if ( ! in_array( $canonical, $normalized_proxies, true ) ) {
				$normalized_proxies[] = $canonical;
			}
		}

		$this->trusted_proxy_ips = $normalized_proxies;
	}

	/**
	 * Resolve the trusted canonical client IP from a server environment map (e.g. `$_SERVER`).
	 *
	 * Returns `null` if `REMOTE_ADDR` is missing or invalid (allowing callers to proceed
	 * with per-user/per-mobile rate limiting without trusting spoofed headers).
	 *
	 * @param array<string,mixed>|null $server Optional `$_SERVER` map (defaults to `$_SERVER`).
	 * @return SensitiveValue|null Canonical IP address wrapped in `SensitiveValue`, or `null` if unavailable.
	 */
	public function resolve( ?array $server = null ): ?SensitiveValue {
		$env = $server ?? $_SERVER;

		if ( ! isset( $env['REMOTE_ADDR'] ) || ! is_string( $env['REMOTE_ADDR'] ) ) {
			return null;
		}

		$raw_remote = trim( $env['REMOTE_ADDR'] );
		if ( '' === $raw_remote ) {
			return null;
		}

		try {
			$canonical_remote = IdentityFingerprinter::normalize_ip( $raw_remote );
		} catch ( ValidationException ) {
			return null;
		}

		// Default fail-safe: if no trusted proxies are configured or REMOTE_ADDR is not a trusted proxy,
		// ignore all X-Forwarded-For / X-Real-IP / CF-Connecting-IP headers and return REMOTE_ADDR.
		if (
			array() === $this->trusted_proxy_ips
			|| ! in_array( $canonical_remote, $this->trusted_proxy_ips, true )
		) {
			return new SensitiveValue( $canonical_remote );
		}

		// REMOTE_ADDR is an explicitly trusted proxy: inspect HTTP_X_FORWARDED_FOR right-to-left.
		if ( isset( $env['HTTP_X_FORWARDED_FOR'] ) && is_string( $env['HTTP_X_FORWARDED_FOR'] ) ) {
			$parts       = explode( ',', $env['HTTP_X_FORWARDED_FOR'] );
			$right_first = array_reverse( $parts );

			foreach ( $right_first as $candidate ) {
				$trimmed = trim( $candidate );
				if ( '' === $trimmed ) {
					continue;
				}

				try {
					$canonical_hop = IdentityFingerprinter::normalize_ip( $trimmed );
				} catch ( ValidationException ) {
					// Malformed hop in X-Forwarded-For: stop trusting further left hops and fall back to REMOTE_ADDR.
					return new SensitiveValue( $canonical_remote );
				}

				if ( ! in_array( $canonical_hop, $this->trusted_proxy_ips, true ) ) {
					return new SensitiveValue( $canonical_hop );
				}
			}
		}

		return new SensitiveValue( $canonical_remote );
	}
}
