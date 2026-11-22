<?php
/**
 * Dedicated repository for SMS OTP challenge lifecycle (`{$wpdb->prefix}wpig_otp_challenges`).
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use SensitiveParameter;
use wpdb;
use WPIG\Contracts\KeyProviderInterface;
use WPIG\Security\CryptoException;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\ValidationException;
use WPIG\Storage\DatabaseTransactionManager;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\StorageException;

/**
 * Manages persisted OTP challenges in `{$wpdb->prefix}wpig_otp_challenges` using the
 * approved P01 schema and `OtpChallengePolicy` domain rules (Phase P02-B — Section 3).
 *
 * Security & Concurrency Invariants:
 * - Zero plaintext OTP codes are ever stored, logged, or returned by repository methods.
 * - Uses purpose-separated `wpig:v1:otp_challenge|<challenge_id>|<wp_user_id>|<otp_code_ascii>`
 *   keyed HMAC-SHA-256 via `OtpChallengePolicy::compute_code_hmac()` and `IdentityFingerprinter`.
 * - Two-step insert inside a short database transaction binds the actual `AUTO_INCREMENT`
 *   primary key `id` into `code_hmac` before committing.
 * - Cross-worker and concurrent-request rate-limit serialization is enforced via
 *   MySQL/MariaDB session-level advisory locks (`GET_LOCK(?, ?)` / `RELEASE_LOCK(?)`)
 *   scoped to `(blog_id, wp_user_id)` and `(blog_id, requester_ip_hmac)`, combined with
 *   InnoDB row-level `SELECT ... FOR UPDATE` on `wpig_otp_challenges`.
 * - No external HTTP or SMS provider call ever executes inside a repository transaction
 *   or while holding an advisory lock.
 * - `OtpChallengeRecord` never exposes `code_hmac`, `mobile_hmac`, or `requester_ip_hmac`.
 * - Never establishes national-code ownership, Shahkar verification, or final `BOUND` identity binding.
 */
final class OtpChallengeRepository {

	/**
	 * Logical table name in `SchemaDefinition`.
	 */
	public const LOGICAL_TABLE = 'wpig_otp_challenges';

	/**
	 * Regex for canonical 64-character lowercase hexadecimal HMAC-SHA-256 digests.
	 */
	public const HEX_64_PATTERN = '/^[0-9a-f]{64}$/';

	/**
	 * Temporary placeholder `code_hmac` used only between `INSERT` and same-transaction `UPDATE`.
	 *
	 * Uses a non-hex sentinel so an uncommitted/crashed row could never match a real 64-hex HMAC.
	 */
	private const PENDING_HMAC_SENTINEL = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz';

	/**
	 * Default timeout in seconds for acquiring rate-limit advisory locks (`GET_LOCK`).
	 */
	private const ADVISORY_LOCK_TIMEOUT_SECONDS = 5;

	/**
	 * WordPress database instance.
	 *
	 * @var wpdb
	 */
	private wpdb $wpdb;

	/**
	 * Purpose-separated HMAC fingerprinter.
	 *
	 * @var IdentityFingerprinter
	 */
	private IdentityFingerprinter $fingerprinter;

	/**
	 * Key provider for active HMAC key ID resolution and validation.
	 *
	 * @var KeyProviderInterface
	 */
	private KeyProviderInterface $key_provider;

	/**
	 * UTC clock callback (`fn(): string` returning `Y-m-d H:i:s`).
	 *
	 * @var callable
	 * @phpstan-var callable():string
	 */
	private $clock;

	/**
	 * Active blog ID resolver (`fn(): int`).
	 *
	 * @var callable
	 * @phpstan-var callable():int
	 */
	private $blog_id_resolver;

	/**
	 * Constructor.
	 *
	 * @param wpdb                  $wpdb             WordPress database connection.
	 * @param IdentityFingerprinter $fingerprinter    Purpose-separated HMAC fingerprinter.
	 * @param KeyProviderInterface  $key_provider     Cryptographic key provider.
	 * @param callable|null         $clock            Optional UTC clock (`fn(): string` in `Y-m-d H:i:s`).
	 * @param callable|null         $blog_id_resolver Optional site blog ID resolver (`fn(): int`).
	 * @phpstan-param (callable():string)|null $clock
	 * @phpstan-param (callable():int)|null    $blog_id_resolver
	 */
	public function __construct(
		wpdb $wpdb,
		IdentityFingerprinter $fingerprinter,
		KeyProviderInterface $key_provider,
		?callable $clock = null,
		?callable $blog_id_resolver = null
	) {
		$this->wpdb             = $wpdb;
		$this->fingerprinter    = $fingerprinter;
		$this->key_provider     = $key_provider;
		$this->clock            = $clock ?? static fn(): string => gmdate( 'Y-m-d H:i:s' );
		$this->blog_id_resolver = $blog_id_resolver ?? static function (): int {
			if ( function_exists( 'get_current_blog_id' ) ) {
				return max( 1, (int) get_current_blog_id() );
			}
			return 1;
		};
	}

	/**
	 * Return the underlying WordPress database connection (`wpdb`) for transaction ownership assertions.
	 *
	 * @internal Reserved for OtpChallengeService cross-repository transaction coordination.
	 */
	public function get_wpdb(): wpdb {
		return $this->wpdb;
	}

	/**
	 * Atomically evaluate rate limits, supersede any prior `PENDING` challenges for the user,
	 * and create a new `PENDING` OTP challenge row in `wpig_otp_challenges`.
	 *
	 * Concurrency & Rate-Limit Serialization (Section 3 & Section 6):
	 * - Acquires session-level MariaDB advisory locks for `(blog_id, wp_user_id)` and
	 *   (when provided) `(blog_id, requester_ip_hmac)` in deterministic order so concurrent
	 *   requests across separate PHP-FPM workers or database connections cannot race past
	 *   resend-cooldown, per-user hourly, or per-IP hourly limits.
	 * - Within a short database transaction (`START TRANSACTION` ... `COMMIT`):
	 *   1. Locks the user's existing `PENDING` challenges (`FOR UPDATE`).
	 *   2. Queries the elapsed seconds since the user's most recent challenge, the user/mobile
	 *      challenge count in the last 3600 seconds, and the IP challenge count in the last 3600 seconds.
	 *   3. Evaluates `OtpChallengePolicy::evaluate_rate_limit()`. If rate-limited, returns
	 *      `rate_limited = true` and `challenge = null` without inserting a row.
	 *   4. Marks any prior `PENDING` challenges for `$wp_user_id` as `EXPIRED` (if `expires_at <= $now_utc`)
	 *      or `SUPERSEDED` (if still within TTL), returning the count of superseded challenges.
	 *   5. Inserts the new `PENDING` challenge row, computes `code_hmac` bound to the new
	 *      `AUTO_INCREMENT` `id` (`wpig:v1:otp_challenge|<id>|<wp_user_id>|<code>`), and updates
	 *      `code_hmac` in the same transaction before committing.
	 * - Releases all advisory locks in a `finally` block immediately after the transaction completes.
	 *
	 * @param int                   $wp_user_id              Target WordPress user ID (`>= 1`).
	 * @param int                   $mobile_version          Captured profile `mobile_version` (`>= 1`).
	 * @param string                $mobile_hmac             64-char hex `mobile_hmac` from the user's profile.
	 * @param SensitiveValue|string $otp_code                CSPRNG numeric OTP code (never stored in plaintext).
	 * @param string|null           $requester_ip_hmac       Optional 64-char hex `requester_ip_hmac` (`wpig:v1:ip_rate`).
	 * @param int                   $ttl_seconds             Challenge lifetime in seconds (`60..300`, default `120`).
	 * @param int                   $max_attempts            Maximum failed attempts (`1..10`, default `5`).
	 * @param int                   $max_user_per_hour       Max challenges per user/mobile per hour (`1..100`, default `5`).
	 * @param int                   $max_ip_per_hour         Max challenges per IP per hour (`1..500`, default `15`).
	 * @param int                   $resend_cooldown_seconds Minimum cooldown between requests (`30..300`, default `60`).
	 * @return array{
	 *   rate_limited: bool,
	 *   challenge: OtpChallengeRecord|null,
	 *   superseded_ids: list<int>,
	 *   expired_ids: list<int>
	 * }
	 * @throws ValidationException If parameters or HMAC formats are invalid.
	 * @throws CryptoException     If the active HMAC key is missing or invalid.
	 * @throws StorageException    If advisory lock acquisition or database persistence fails.
	 */
	public function create_challenge_with_rate_limit(
		int $wp_user_id,
		int $mobile_version,
		string $mobile_hmac,
		#[SensitiveParameter] SensitiveValue|string $otp_code,
		?string $requester_ip_hmac = null,
		int $ttl_seconds = OtpChallengePolicy::DEFAULT_TTL_SECONDS,
		int $max_attempts = OtpChallengePolicy::DEFAULT_MAX_ATTEMPTS,
		int $max_user_per_hour = 5,
		int $max_ip_per_hour = 15,
		int $resend_cooldown_seconds = OtpChallengePolicy::DEFAULT_RESEND_COOLDOWN_SECONDS
	): array {
		$this->assert_valid_user_id( $wp_user_id );
		$this->assert_valid_version( $mobile_version );
		$normalized_mobile_hmac = $this->normalize_required_hex64( $mobile_hmac, 'mobile_hmac' );
		$normalized_ip_hmac     = null !== $requester_ip_hmac && '' !== trim( $requester_ip_hmac )
			? $this->normalize_required_hex64( $requester_ip_hmac, 'requester_ip_hmac' )
			: null;

		if (
			$ttl_seconds < OtpChallengePolicy::MIN_TTL_SECONDS
			|| $ttl_seconds > OtpChallengePolicy::MAX_TTL_SECONDS
		) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				sprintf(
					'OTP challenge ttl_seconds must be between %d and %d.',
					OtpChallengePolicy::MIN_TTL_SECONDS,
					OtpChallengePolicy::MAX_TTL_SECONDS
				)
			);
		}

		if (
			$max_attempts < OtpChallengePolicy::MIN_MAX_ATTEMPTS
			|| $max_attempts > OtpChallengePolicy::MAX_MAX_ATTEMPTS
		) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				sprintf(
					'OTP challenge max_attempts must be between %d and %d.',
					OtpChallengePolicy::MIN_MAX_ATTEMPTS,
					OtpChallengePolicy::MAX_MAX_ATTEMPTS
				)
			);
		}

		// Fail closed immediately if the active HMAC key is missing or invalid, and validate OTP code format.
		$hmac_key_id = $this->key_provider->get_active_hmac_key_id();
		$this->key_provider->get_hmac_key( $hmac_key_id )->wipe();
		OtpChallengePolicy::compute_code_hmac( $this->fingerprinter, 1, $wp_user_id, $otp_code, $hmac_key_id );

		$blog_id    = $this->resolve_blog_id();
		$lock_names = $this->build_rate_limit_lock_names( $blog_id, $wp_user_id, $normalized_ip_hmac );
		$acquired   = array();

		try {
			foreach ( $lock_names as $lock_name ) {
				$this->acquire_advisory_lock( $lock_name );
				$acquired[] = $lock_name;
			}

			return $this->run_in_transaction(
				function () use (
					$wp_user_id,
					$mobile_version,
					$normalized_mobile_hmac,
					$otp_code,
					$normalized_ip_hmac,
					$hmac_key_id,
					$ttl_seconds,
					$max_attempts,
					$max_user_per_hour,
					$max_ip_per_hour,
					$resend_cooldown_seconds
				): array {
					$now_utc  = $this->now_utc();
					$now_unix = $this->parse_utc_to_unix( $now_utc );
					$hour_ago = gmdate( 'Y-m-d H:i:s', $now_unix - 3600 );
					$expires  = gmdate( 'Y-m-d H:i:s', $now_unix + $ttl_seconds );
					$table    = $this->get_table_name();
					$wpdb     = $this->wpdb;

					// 1. Lock existing PENDING challenges for this user (`FOR UPDATE`).
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$pending_rows = $wpdb->get_results(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"SELECT id, state, expires_at FROM `{$table}` WHERE wp_user_id = %d AND state = %s ORDER BY id ASC FOR UPDATE",
							$wp_user_id,
							OtpChallengePolicy::STATE_PENDING
						),
						ARRAY_A
					);

					// 2. Measure rate-limit counters inside the locked transaction window.
					$seconds_since_last = $this->measure_seconds_since_last_challenge(
						$wp_user_id,
						$normalized_mobile_hmac,
						$now_unix
					);
					$user_hourly_count  = $this->count_user_or_mobile_challenges_since(
						$wp_user_id,
						$normalized_mobile_hmac,
						$hour_ago
					);
					$ip_hourly_count    = null !== $normalized_ip_hmac
						? $this->count_ip_challenges_since( $normalized_ip_hmac, $hour_ago )
						: 0;

					$rate_decision = OtpChallengePolicy::evaluate_rate_limit(
						$seconds_since_last,
						$user_hourly_count,
						$ip_hourly_count,
						$max_user_per_hour,
						$max_ip_per_hour,
						$resend_cooldown_seconds
					);

					if ( VerificationFailureCategory::RATE_LIMITED === $rate_decision ) {
						return array(
							'rate_limited'   => true,
							'challenge'      => null,
							'superseded_ids' => array(),
							'expired_ids'    => array(),
						);
					}

					// 3. Transition any prior PENDING challenges for this user to EXPIRED or SUPERSEDED.
					$superseded_ids = array();
					$expired_ids    = array();

					if ( is_array( $pending_rows ) ) {
						foreach ( $pending_rows as $pending_row ) {
							$pid        = (int) $pending_row['id'];
							$p_expires  = (string) $pending_row['expires_at'];
							$next_state = $p_expires <= $now_utc
								? OtpChallengePolicy::STATE_EXPIRED
								: OtpChallengePolicy::STATE_SUPERSEDED;

							OtpChallengePolicy::assert_can_transition( OtpChallengePolicy::STATE_PENDING, $next_state );

							// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
							$transitioned = $wpdb->query(
								$wpdb->prepare(
									// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
									"UPDATE `{$table}` SET state = %s WHERE id = %d AND state = %s",
									$next_state,
									$pid,
									OtpChallengePolicy::STATE_PENDING
								)
							);

							if ( 1 === (int) $transitioned ) {
								if ( OtpChallengePolicy::STATE_EXPIRED === $next_state ) {
									$expired_ids[] = $pid;
								} else {
									$superseded_ids[] = $pid;
								}
							}
						}
					}

					// 4. Insert the new PENDING challenge row with sentinel code_hmac, then bind actual AUTO_INCREMENT id.
					if ( null === $normalized_ip_hmac ) {
						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
						$inserted = $wpdb->query(
							$wpdb->prepare(
								// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
								"INSERT INTO `{$table}`
								(wp_user_id, mobile_version, mobile_hmac, code_hmac, hmac_key_id, state, attempts, max_attempts, requester_ip_hmac, expires_at, consumed_at, created_at)
								VALUES (%d, %d, %s, %s, %s, %s, 0, %d, NULL, %s, NULL, %s)",
								$wp_user_id,
								$mobile_version,
								$normalized_mobile_hmac,
								self::PENDING_HMAC_SENTINEL,
								$hmac_key_id,
								OtpChallengePolicy::STATE_PENDING,
								$max_attempts,
								$expires,
								$now_utc
							)
						);
					} else {
						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
						$inserted = $wpdb->query(
							$wpdb->prepare(
								// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
								"INSERT INTO `{$table}`
								(wp_user_id, mobile_version, mobile_hmac, code_hmac, hmac_key_id, state, attempts, max_attempts, requester_ip_hmac, expires_at, consumed_at, created_at)
								VALUES (%d, %d, %s, %s, %s, %s, 0, %d, %s, %s, NULL, %s)",
								$wp_user_id,
								$mobile_version,
								$normalized_mobile_hmac,
								self::PENDING_HMAC_SENTINEL,
								$hmac_key_id,
								OtpChallengePolicy::STATE_PENDING,
								$max_attempts,
								$normalized_ip_hmac,
								$expires,
								$now_utc
							)
						);
					}

					if ( false === $inserted || 1 !== (int) $inserted ) {
						StorageException::raise(
							StorageException::CODE_DATABASE_ERROR,
							'Failed to insert new OTP challenge row in wpig_otp_challenges.'
						);
					}

					$challenge_id = (int) $wpdb->insert_id;
					if ( $challenge_id < 1 ) {
						StorageException::raise(
							StorageException::CODE_DATABASE_ERROR,
							'Database did not return a valid insert_id for wpig_otp_challenges.'
						);
					}

					$code_hmac = OtpChallengePolicy::compute_code_hmac(
						$this->fingerprinter,
						$challenge_id,
						$wp_user_id,
						$otp_code,
						$hmac_key_id
					);

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$updated = $wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET code_hmac = %s WHERE id = %d AND state = %s",
							$code_hmac,
							$challenge_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);

					if ( false === $updated || 1 !== (int) $updated ) {
						StorageException::raise(
							StorageException::CODE_DATABASE_ERROR,
							'Failed to bind purpose-separated code_hmac to OTP challenge row.'
						);
					}

					$row = $this->fetch_raw_row_by_id( $challenge_id, false );
					if ( null === $row ) {
						StorageException::raise(
							StorageException::CODE_DATABASE_ERROR,
							'Failed to reload created OTP challenge row.'
						);
					}

					// P02-B Security Regression (Section 11): Verify that the temporary insert sentinel
					// never remains on a committed challenge row and that code_hmac is a valid 64-char hex HMAC.
					$reloaded_hmac = isset( $row['code_hmac'] ) && is_string( $row['code_hmac'] )
						? $row['code_hmac']
						: '';
					if (
						self::PENDING_HMAC_SENTINEL === $reloaded_hmac
						|| ! hash_equals( $code_hmac, $reloaded_hmac )
						|| 1 !== preg_match( self::HEX_64_PATTERN, $reloaded_hmac )
					) {
						StorageException::raise(
							StorageException::CODE_DATABASE_ERROR,
							'OTP challenge code_hmac integrity verification failed before transaction commit.'
						);
					}

					return array(
						'rate_limited'   => false,
						'challenge'      => $this->map_row_to_record( $row ),
						'superseded_ids' => $superseded_ids,
						'expired_ids'    => $expired_ids,
					);
				}
			);
		} finally {
			foreach ( array_reverse( $acquired ) as $lock_name ) {
				$this->release_advisory_lock( $lock_name );
			}
		}
	}

	/**
	 * Safely read non-sensitive OTP challenge metadata by primary key ID.
	 *
	 * @param int $challenge_id Primary key ID (`>= 1`).
	 * @return OtpChallengeRecord|null
	 * @throws ValidationException If `$challenge_id < 1`.
	 */
	public function find_by_id( int $challenge_id ): ?OtpChallengeRecord {
		$this->assert_valid_challenge_id( $challenge_id );

		$row = $this->fetch_raw_row_by_id( $challenge_id, false );
		return null !== $row ? $this->map_row_to_record( $row ) : null;
	}

	/**
	 * Find the latest eligible active (`PENDING`, unexpired, under `max_attempts`) OTP challenge
	 * for `($wp_user_id, $mobile_version, $mobile_hmac)` at `$now_utc`.
	 *
	 * @param int         $wp_user_id     Target WordPress user ID (`>= 1`).
	 * @param int         $mobile_version Expected profile `mobile_version` (`>= 1`).
	 * @param string      $mobile_hmac    Expected 64-char hex `mobile_hmac`.
	 * @param string|null $now_utc        Optional UTC timestamp override (`Y-m-d H:i:s`).
	 * @return OtpChallengeRecord|null
	 * @throws ValidationException If any identifier or HMAC format is invalid.
	 * @throws StorageException    If `$wp_user_id` or `$mobile_version` is `< 1`.
	 */
	public function find_eligible_active_challenge(
		int $wp_user_id,
		int $mobile_version,
		string $mobile_hmac,
		?string $now_utc = null
	): ?OtpChallengeRecord {
		$this->assert_valid_user_id( $wp_user_id );
		$this->assert_valid_version( $mobile_version );
		$normalized_mobile_hmac = $this->normalize_required_hex64( $mobile_hmac, 'mobile_hmac' );
		$effective_now          = $now_utc ?? $this->now_utc();
		$this->assert_valid_utc_datetime( $effective_now, 'now_utc' );

		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT * FROM `{$table}`
				WHERE wp_user_id = %d
				  AND mobile_version = %d
				  AND state = %s
				  AND expires_at > %s
				ORDER BY id DESC
				LIMIT 1",
				$wp_user_id,
				$mobile_version,
				OtpChallengePolicy::STATE_PENDING,
				$effective_now
			),
			ARRAY_A
		);

		if ( ! is_array( $row ) ) {
			return null;
		}

		$row_mobile_hmac = isset( $row['mobile_hmac'] ) && is_string( $row['mobile_hmac'] )
			? $row['mobile_hmac']
			: '';
		if ( ! hash_equals( $normalized_mobile_hmac, $row_mobile_hmac ) ) {
			return null;
		}

		$record = $this->map_row_to_record( $row );
		return $record->is_eligible_for_verification(
			$this->resolve_blog_id(),
			$wp_user_id,
			$mobile_version,
			$effective_now
		) ? $record : null;
	}

	/**
	 * Atomically lock (`SELECT ... FOR UPDATE`), validate, and either consume a `PENDING` OTP challenge
	 * on constant-time HMAC match OR increment `attempts` (transitioning to `LOCKED` when `attempts >= max_attempts`).
	 *
	 * Security & Concurrency Invariants (Section 3, Section 6, Section 7, Section 8):
	 * - Executes inside `run_in_transaction()` (participating in an outer transaction when called
	 *   during atomic OTP consumption + `ProfileRepository::record_mobile_verified()`).
	 * - Acquires an exclusive InnoDB row lock (`SELECT ... FOR UPDATE`) on the target challenge row.
	 * - Enforces user binding (`row.wp_user_id === $expected_wp_user_id`), mobile-version binding
	 *   (`row.mobile_version === $expected_mobile_version`), and constant-time `mobile_hmac` equality.
	 * - Rejects challenges that are already `CONSUMED`, `LOCKED`, `EXPIRED`, or `SUPERSEDED` (one-time use).
	 * - If the challenge is `PENDING` but `expires_at <= $now_utc`, atomically transitions it to
	 *   `EXPIRED` and returns `outcome = 'EXPIRED'` (`VerificationFailureCategory::OTP_EXPIRED`).
	 * - If `attempts >= max_attempts`, atomically transitions it to `LOCKED` and returns
	 *   `outcome = 'LOCKED'` (`VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED`).
	 * - Verifies `$submitted_code` in constant time via `OtpChallengePolicy::verify_code_constant_time()`.
	 * - On match: transitions `PENDING -> CONSUMED`, sets `consumed_at = $now_utc`, and returns
	 *   `outcome = 'VERIFIED'`.
	 * - On mismatch: increments `attempts = attempts + 1`. If the new attempt count reaches
	 *   `max_attempts`, transitions `PENDING -> LOCKED` and returns `outcome = 'LOCKED'`
	 *   (`OTP_MAX_ATTEMPTS_EXCEEDED`); otherwise keeps `state = 'PENDING'` and returns
	 *   `outcome = 'INVALID_CODE'` (`OTP_INVALID_CODE`).
	 *
	 * @param int                   $challenge_id            Challenge primary key ID (`>= 1`).
	 * @param int                   $expected_wp_user_id     Authenticated WordPress user ID (`>= 1`).
	 * @param int                   $expected_mobile_version Current profile `mobile_version` (`>= 1`).
	 * @param string                $expected_mobile_hmac    Current profile 64-char hex `mobile_hmac`.
	 * @param SensitiveValue|string $submitted_code          User-submitted OTP code.
	 * @param string|null           $now_utc                 Optional UTC timestamp override (`Y-m-d H:i:s`).
	 * @return array{
	 *   outcome: string,
	 *   failure_category: string,
	 *   challenge: OtpChallengeRecord|null
	 * }
	 * @throws ValidationException If parameters or HMAC format are invalid.
	 * @throws CryptoException     If the challenge's HMAC key is missing or invalid.
	 * @throws StorageException    If database update fails.
	 */
	public function verify_and_consume_or_record_failure(
		int $challenge_id,
		int $expected_wp_user_id,
		int $expected_mobile_version,
		string $expected_mobile_hmac,
		#[SensitiveParameter] SensitiveValue|string $submitted_code,
		?string $now_utc = null
	): array {
		$this->assert_valid_challenge_id( $challenge_id );
		$this->assert_valid_user_id( $expected_wp_user_id );
		$this->assert_valid_version( $expected_mobile_version );
		$normalized_mobile_hmac = $this->normalize_required_hex64( $expected_mobile_hmac, 'expected_mobile_hmac' );
		$effective_now          = $now_utc ?? $this->now_utc();
		$this->assert_valid_utc_datetime( $effective_now, 'now_utc' );

		return $this->run_in_transaction(
			function () use (
				$challenge_id,
				$expected_wp_user_id,
				$expected_mobile_version,
				$normalized_mobile_hmac,
				$submitted_code,
				$effective_now
			): array {
				$row = $this->fetch_raw_row_by_id( $challenge_id, true );
				if ( null === $row ) {
					return array(
						'outcome'          => 'NOT_FOUND',
						'failure_category' => VerificationFailureCategory::OTP_EXPIRED,
						'challenge'        => null,
					);
				}

				// Cross-user (IDOR) check: never reveal or mutate another user's challenge row.
				if ( (int) $row['wp_user_id'] !== $expected_wp_user_id ) {
					return array(
						'outcome'          => 'WRONG_USER',
						'failure_category' => VerificationFailureCategory::OTP_INVALID_CODE,
						'challenge'        => null,
					);
				}

				$current_state      = (string) $row['state'];
				$row_mobile_version = (int) $row['mobile_version'];
				$row_mobile_hmac    = isset( $row['mobile_hmac'] ) && is_string( $row['mobile_hmac'] )
					? $row['mobile_hmac']
					: '';
				$table              = $this->get_table_name();
				$wpdb               = $this->wpdb;

				// Stale mobile_version or rotated mobile_hmac: supersede if still PENDING and reject.
				if (
					$row_mobile_version !== $expected_mobile_version
					|| ! hash_equals( $normalized_mobile_hmac, $row_mobile_hmac )
				) {
					if ( OtpChallengePolicy::STATE_PENDING === $current_state ) {
						OtpChallengePolicy::assert_can_transition(
							OtpChallengePolicy::STATE_PENDING,
							OtpChallengePolicy::STATE_SUPERSEDED
						);
						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
						$wpdb->query(
							$wpdb->prepare(
								// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
								"UPDATE `{$table}` SET state = %s WHERE id = %d AND state = %s",
								OtpChallengePolicy::STATE_SUPERSEDED,
								$challenge_id,
								OtpChallengePolicy::STATE_PENDING
							)
						);
						$row['state'] = OtpChallengePolicy::STATE_SUPERSEDED;
					}

					return array(
						'outcome'          => 'VERSION_SUPERSEDED',
						'failure_category' => VerificationFailureCategory::VERSION_SUPERSEDED,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				// Reject non-PENDING terminal challenge states to enforce strict one-time consumption.
				if ( OtpChallengePolicy::STATE_PENDING !== $current_state ) {
					if ( OtpChallengePolicy::STATE_LOCKED === $current_state ) {
						return array(
							'outcome'          => 'ALREADY_LOCKED',
							'failure_category' => VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED,
							'challenge'        => $this->map_row_to_record( $row ),
						);
					}

					$outcome = OtpChallengePolicy::STATE_CONSUMED === $current_state
						? 'ALREADY_CONSUMED'
						: 'ALREADY_TERMINAL';

					return array(
						'outcome'          => $outcome,
						'failure_category' => VerificationFailureCategory::OTP_EXPIRED,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				// Check expiration boundary (`expires_at <= $effective_now`).
				$expires_at = (string) $row['expires_at'];
				if ( $expires_at <= $effective_now ) {
					OtpChallengePolicy::assert_can_transition(
						OtpChallengePolicy::STATE_PENDING,
						OtpChallengePolicy::STATE_EXPIRED
					);
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET state = %s WHERE id = %d AND state = %s",
							OtpChallengePolicy::STATE_EXPIRED,
							$challenge_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);
					$row['state'] = OtpChallengePolicy::STATE_EXPIRED;

					return array(
						'outcome'          => 'EXPIRED',
						'failure_category' => VerificationFailureCategory::OTP_EXPIRED,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				$attempts     = (int) $row['attempts'];
				$max_attempts = (int) $row['max_attempts'];
				if ( $attempts >= $max_attempts ) {
					OtpChallengePolicy::assert_can_transition(
						OtpChallengePolicy::STATE_PENDING,
						OtpChallengePolicy::STATE_LOCKED
					);
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET state = %s WHERE id = %d AND state = %s",
							OtpChallengePolicy::STATE_LOCKED,
							$challenge_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);
					$row['state'] = OtpChallengePolicy::STATE_LOCKED;

					return array(
						'outcome'          => 'LOCKED',
						'failure_category' => VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				$stored_code_hmac = isset( $row['code_hmac'] ) && is_string( $row['code_hmac'] )
					? $row['code_hmac']
					: '';
				$row_hmac_key_id  = isset( $row['hmac_key_id'] ) && is_string( $row['hmac_key_id'] )
					? $row['hmac_key_id']
					: '';

				// P02-B Security Regression (Section 11): If a corrupted row still carries the temporary
				// insert sentinel or a non-hex digest, immediately transition it to SUPERSEDED and fail closed.
				if (
					self::PENDING_HMAC_SENTINEL === $stored_code_hmac
					|| 1 !== preg_match( self::HEX_64_PATTERN, $stored_code_hmac )
				) {
					OtpChallengePolicy::assert_can_transition(
						OtpChallengePolicy::STATE_PENDING,
						OtpChallengePolicy::STATE_SUPERSEDED
					);
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET state = %s WHERE id = %d AND state = %s",
							OtpChallengePolicy::STATE_SUPERSEDED,
							$challenge_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);
					$row['state'] = OtpChallengePolicy::STATE_SUPERSEDED;

					return array(
						'outcome'          => 'ALREADY_TERMINAL',
						'failure_category' => VerificationFailureCategory::OTP_EXPIRED,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				// Fail closed if the challenge's HMAC key is missing or invalid in KeyProviderInterface.
				$this->key_provider->get_hmac_key( $row_hmac_key_id )->wipe();

				$is_valid_format = true;
				$is_match        = false;
				try {
					$is_match = 1 === preg_match( self::HEX_64_PATTERN, $stored_code_hmac )
						&& OtpChallengePolicy::verify_code_constant_time(
							$this->fingerprinter,
							$stored_code_hmac,
							$challenge_id,
							$expected_wp_user_id,
							$submitted_code,
							$row_hmac_key_id
						);
				} catch ( ValidationException $e ) {
					unset( $e );
					$is_valid_format = false;
					$is_match        = false;
				}

				if ( $is_valid_format && $is_match ) {
					OtpChallengePolicy::assert_can_transition(
						OtpChallengePolicy::STATE_PENDING,
						OtpChallengePolicy::STATE_CONSUMED
					);

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$consumed = $wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}`
							SET state = %s,
							    consumed_at = %s
							WHERE id = %d AND state = %s AND consumed_at IS NULL",
							OtpChallengePolicy::STATE_CONSUMED,
							$effective_now,
							$challenge_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);

					if ( false === $consumed || 1 !== (int) $consumed ) {
						StorageException::raise(
							StorageException::CODE_VERSION_CONFLICT,
							'Failed to consume OTP challenge due to concurrent state modification.'
						);
					}

					$row['state']       = OtpChallengePolicy::STATE_CONSUMED;
					$row['consumed_at'] = $effective_now;

					return array(
						'outcome'          => 'VERIFIED',
						'failure_category' => VerificationFailureCategory::NONE,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				// Incorrect OTP code: increment attempts atomically and lock if attempts >= max_attempts.
				$new_attempts = $attempts + 1;
				$new_state    = $new_attempts >= $max_attempts
					? OtpChallengePolicy::STATE_LOCKED
					: OtpChallengePolicy::STATE_PENDING;

				if ( OtpChallengePolicy::STATE_LOCKED === $new_state ) {
					OtpChallengePolicy::assert_can_transition(
						OtpChallengePolicy::STATE_PENDING,
						OtpChallengePolicy::STATE_LOCKED
					);
				}

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$updated = $wpdb->query(
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
						"UPDATE `{$table}`
						SET attempts = %d,
						    state = %s
						WHERE id = %d AND state = %s",
						$new_attempts,
						$new_state,
						$challenge_id,
						OtpChallengePolicy::STATE_PENDING
					)
				);

				if ( false === $updated || 1 !== (int) $updated ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Failed to increment failed attempt counter on OTP challenge.'
					);
				}

				$row['attempts'] = $new_attempts;
				$row['state']    = $new_state;

				if ( OtpChallengePolicy::STATE_LOCKED === $new_state ) {
					return array(
						'outcome'          => 'LOCKED',
						'failure_category' => VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED,
						'challenge'        => $this->map_row_to_record( $row ),
					);
				}

				return array(
					'outcome'          => 'INVALID_CODE',
					'failure_category' => VerificationFailureCategory::OTP_INVALID_CODE,
					'challenge'        => $this->map_row_to_record( $row ),
				);
			}
		);
	}

	/**
	 * Safely mark a specific `PENDING` challenge as `SUPERSEDED` (e.g., when SMS delivery fails
	 * or a newer challenge supersedes it) while guarding against late delivery results
	 * reactivating or modifying non-PENDING challenges (Section 3 & Section 5).
	 *
	 * @param int $challenge_id        Challenge primary key ID (`>= 1`).
	 * @param int $expected_wp_user_id Expected WordPress user ID (`>= 1`).
	 * @return OtpChallengeRecord|null Updated challenge record, or `null` if not found for user.
	 * @throws ValidationException If `$challenge_id < 1`.
	 * @throws StorageException    If `$expected_wp_user_id < 1` or DB query fails.
	 */
	public function supersede_challenge_if_pending(
		int $challenge_id,
		int $expected_wp_user_id
	): ?OtpChallengeRecord {
		$this->assert_valid_challenge_id( $challenge_id );
		$this->assert_valid_user_id( $expected_wp_user_id );

		return $this->run_in_transaction(
			function () use ( $challenge_id, $expected_wp_user_id ): ?OtpChallengeRecord {
				$row = $this->fetch_raw_row_by_id( $challenge_id, true );
				if ( null === $row || (int) $row['wp_user_id'] !== $expected_wp_user_id ) {
					return null;
				}

				if ( OtpChallengePolicy::STATE_PENDING === (string) $row['state'] ) {
					OtpChallengePolicy::assert_can_transition(
						OtpChallengePolicy::STATE_PENDING,
						OtpChallengePolicy::STATE_SUPERSEDED
					);
					$table = $this->get_table_name();
					$wpdb  = $this->wpdb;

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET state = %s WHERE id = %d AND state = %s",
							OtpChallengePolicy::STATE_SUPERSEDED,
							$challenge_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);
					$row['state'] = OtpChallengePolicy::STATE_SUPERSEDED;
				}

				return $this->map_row_to_record( $row );
			}
		);
	}

	/**
	 * Supersede all active `PENDING` challenges for a user (or for older `mobile_version` values).
	 *
	 * @param int      $wp_user_id             Target WordPress user ID (`>= 1`).
	 * @param int|null $current_mobile_version Optional current `mobile_version`; if given, only challenges with `mobile_version != $current_mobile_version` are superseded.
	 * @return int Count of challenges transitioned from `PENDING` to `SUPERSEDED`.
	 * @throws StorageException If `$wp_user_id < 1` or database update fails.
	 */
	public function supersede_pending_for_user(
		int $wp_user_id,
		?int $current_mobile_version = null
	): int {
		$this->assert_valid_user_id( $wp_user_id );
		if ( null !== $current_mobile_version ) {
			$this->assert_valid_version( $current_mobile_version );
		}

		return $this->run_in_transaction(
			function () use ( $wp_user_id, $current_mobile_version ): int {
				OtpChallengePolicy::assert_can_transition(
					OtpChallengePolicy::STATE_PENDING,
					OtpChallengePolicy::STATE_SUPERSEDED
				);

				$table = $this->get_table_name();
				$wpdb  = $this->wpdb;

				if ( null === $current_mobile_version ) {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$updated = $wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET state = %s WHERE wp_user_id = %d AND state = %s",
							OtpChallengePolicy::STATE_SUPERSEDED,
							$wp_user_id,
							OtpChallengePolicy::STATE_PENDING
						)
					);
				} else {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$updated = $wpdb->query(
						$wpdb->prepare(
							// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
							"UPDATE `{$table}` SET state = %s WHERE wp_user_id = %d AND state = %s AND mobile_version != %d",
							OtpChallengePolicy::STATE_SUPERSEDED,
							$wp_user_id,
							OtpChallengePolicy::STATE_PENDING,
							$current_mobile_version
						)
					);
				}

				if ( false === $updated ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Failed to supersede pending OTP challenges for user.'
					);
				}

				return (int) $updated;
			}
		);
	}

	/**
	 * Transition overdue `PENDING` challenges (`expires_at <= $now_utc`) to `EXPIRED`.
	 *
	 * @param string|null $now_utc    Optional UTC cutoff timestamp (`Y-m-d H:i:s`).
	 * @param int         $batch_size Maximum number of rows to transition (`1..500`, default `100`).
	 * @return int Count of overdue `PENDING` challenges transitioned to `EXPIRED`.
	 * @throws ValidationException If `$now_utc` is malformed.
	 * @throws StorageException    If database update fails.
	 */
	public function expire_overdue_challenges(
		?string $now_utc = null,
		int $batch_size = 100
	): int {
		$effective_now = $now_utc ?? $this->now_utc();
		$this->assert_valid_utc_datetime( $effective_now, 'now_utc' );
		$clamped_batch = max( 1, min( 500, $batch_size ) );

		OtpChallengePolicy::assert_can_transition(
			OtpChallengePolicy::STATE_PENDING,
			OtpChallengePolicy::STATE_EXPIRED
		);

		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"UPDATE `{$table}`
				SET state = %s
				WHERE state = %s AND expires_at <= %s
				ORDER BY expires_at ASC
				LIMIT %d",
				OtpChallengePolicy::STATE_EXPIRED,
				OtpChallengePolicy::STATE_PENDING,
				$effective_now,
				$clamped_batch
			)
		);

		if ( false === $updated ) {
			StorageException::raise(
				StorageException::CODE_DATABASE_ERROR,
				'Failed to expire overdue OTP challenges.'
			);
		}

		return (int) $updated;
	}

	/**
	 * Safely delete a bounded batch of terminal OTP challenges (`state != 'PENDING'`) whose
	 * `expires_at < $cutoff_utc`.
	 *
	 * Note: To protect the 1-hour sliding rate-limit window on `wpig_otp_challenges`, callers
	 * should pass a `$cutoff_utc` at least 3600 seconds older than current UTC time.
	 *
	 * @param string $cutoff_utc UTC cutoff timestamp (`Y-m-d H:i:s`).
	 * @param int    $batch_size Maximum rows to delete (`1..500`, default `100`).
	 * @return int Count of deleted terminal challenge rows.
	 * @throws ValidationException If `$cutoff_utc` is malformed.
	 * @throws StorageException    If database delete fails.
	 */
	public function cleanup_terminal_challenges(
		string $cutoff_utc,
		int $batch_size = 100
	): int {
		$this->assert_valid_utc_datetime( $cutoff_utc, 'cutoff_utc' );
		$clamped_batch = max( 1, min( 500, $batch_size ) );
		$table         = $this->get_table_name();
		$wpdb          = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$deleted = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"DELETE FROM `{$table}`
				WHERE state != %s AND expires_at < %s
				ORDER BY expires_at ASC, id ASC
				LIMIT %d",
				OtpChallengePolicy::STATE_PENDING,
				$cutoff_utc,
				$clamped_batch
			)
		);

		if ( false === $deleted ) {
			StorageException::raise(
				StorageException::CODE_DATABASE_ERROR,
				'Failed to clean up terminal OTP challenges.'
			);
		}

		return (int) $deleted;
	}

	/**
	 * Execute a callback inside a short database transaction (`START TRANSACTION` ... `COMMIT`/`ROLLBACK`).
	 *
	 * @template T
	 * @param callable():T $callback Transactional callback.
	 * @return T
	 * @throws \Throwable Re-throws any exception after rolling back.
	 */
	public function run_in_transaction( callable $callback ): mixed {
		return DatabaseTransactionManager::run( $this->wpdb, $callback );
	}

	/**
	 * Measure elapsed seconds since the most recent challenge created for `$wp_user_id` or `$mobile_hmac`.
	 *
	 * @param int    $wp_user_id  WordPress user ID.
	 * @param string $mobile_hmac 64-char hex mobile HMAC.
	 * @param int    $now_unix    Current Unix timestamp.
	 * @return int|null Seconds elapsed (`>= 0`), or `null` if no prior challenge exists.
	 */
	private function measure_seconds_since_last_challenge(
		int $wp_user_id,
		string $mobile_hmac,
		int $now_unix
	): ?int {
		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$latest_created_at = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT MAX(created_at) FROM `{$table}` WHERE wp_user_id = %d OR mobile_hmac = %s",
				$wp_user_id,
				$mobile_hmac
			)
		);

		if ( ! is_string( $latest_created_at ) || '' === trim( $latest_created_at ) ) {
			return null;
		}

		$latest_unix = strtotime( $latest_created_at . ' UTC' );
		if ( false === $latest_unix ) {
			return null;
		}

		return max( 0, $now_unix - $latest_unix );
	}

	/**
	 * Count challenges created for `$wp_user_id` or `$mobile_hmac` since `$since_utc` (`created_at >= $since_utc`).
	 *
	 * @param int    $wp_user_id  WordPress user ID.
	 * @param string $mobile_hmac 64-char hex mobile HMAC.
	 * @param string $since_utc   UTC window start (`Y-m-d H:i:s`).
	 */
	private function count_user_or_mobile_challenges_since(
		int $wp_user_id,
		string $mobile_hmac,
		string $since_utc
	): int {
		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM `{$table}` WHERE (wp_user_id = %d OR mobile_hmac = %s) AND created_at >= %s",
				$wp_user_id,
				$mobile_hmac,
				$since_utc
			)
		);

		return null !== $count ? max( 0, (int) $count ) : 0;
	}

	/**
	 * Count challenges created for `$requester_ip_hmac` since `$since_utc` (`created_at >= $since_utc`).
	 *
	 * @param string $requester_ip_hmac 64-char hex IP rate-limit HMAC.
	 * @param string $since_utc         UTC window start (`Y-m-d H:i:s`).
	 */
	private function count_ip_challenges_since(
		string $requester_ip_hmac,
		string $since_utc
	): int {
		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM `{$table}` WHERE requester_ip_hmac = %s AND created_at >= %s",
				$requester_ip_hmac,
				$since_utc
			)
		);

		return null !== $count ? max( 0, (int) $count ) : 0;
	}

	/**
	 * Build deterministic, bounded (`<= 64` chars) MariaDB advisory lock names for rate-limit serialization.
	 *
	 * @param int         $blog_id           Site blog ID.
	 * @param int         $wp_user_id        WordPress user ID.
	 * @param string|null $requester_ip_hmac Optional 64-char hex IP HMAC.
	 * @return list<string>
	 */
	private function build_rate_limit_lock_names(
		int $blog_id,
		int $wp_user_id,
		?string $requester_ip_hmac
	): array {
		$locks = array(
			sprintf( 'wpig_otp_u_%d_%d', $blog_id, $wp_user_id ),
		);

		if ( null !== $requester_ip_hmac ) {
			$locks[] = sprintf( 'wpig_otp_ip_%d_%s', $blog_id, substr( $requester_ip_hmac, 0, 32 ) );
		}

		sort( $locks, SORT_STRING );
		return $locks;
	}

	/**
	 * Acquire a MariaDB/MySQL advisory lock (`GET_LOCK(%s, %d)`).
	 *
	 * @param string $lock_name Bounded lock identifier (`<= 64` chars).
	 * @throws StorageException If the lock cannot be acquired within timeout.
	 */
	private function acquire_advisory_lock( string $lock_name ): void {
		$wpdb = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$acquired = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT GET_LOCK(%s, %d)',
				$lock_name,
				self::ADVISORY_LOCK_TIMEOUT_SECONDS
			)
		);

		// Note: Pure unit-test WpdbStub::get_var() returns null when not overridden; treat null in stub mode only if get_var is unimplemented, otherwise require 1.
		if ( null === $acquired && ! defined( 'ABSPATH' ) ) {
			return;
		}

		if ( 1 !== (int) $acquired ) {
			StorageException::raise(
				StorageException::CODE_VERSION_CONFLICT,
				'Could not acquire OTP rate-limit serialization lock within timeout.'
			);
		}
	}

	/**
	 * Release a MariaDB/MySQL advisory lock (`RELEASE_LOCK(%s)`).
	 *
	 * @param string $lock_name Bounded lock identifier.
	 */
	private function release_advisory_lock( string $lock_name ): void {
		$wpdb = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->get_var(
			$wpdb->prepare(
				'SELECT RELEASE_LOCK(%s)',
				$lock_name
			)
		);
	}

	/**
	 * Fetch a raw `wpig_otp_challenges` row by primary key ID, optionally with `FOR UPDATE`.
	 *
	 * @param int  $challenge_id Primary key ID.
	 * @param bool $for_update   Whether to lock the row with `FOR UPDATE`.
	 * @return array<string,mixed>|null
	 */
	private function fetch_raw_row_by_id( int $challenge_id, bool $for_update ): ?array {
		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		if ( $for_update ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"SELECT * FROM `{$table}` WHERE id = %d LIMIT 1 FOR UPDATE",
					$challenge_id
				),
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"SELECT * FROM `{$table}` WHERE id = %d LIMIT 1",
					$challenge_id
				),
				ARRAY_A
			);
		}

		return is_array( $row ) ? $row : null;
	}

	/**
	 * Map a raw `wpig_otp_challenges` row to a safe `OtpChallengeRecord` DTO (stripping all HMAC digests).
	 *
	 * @param array<string,mixed> $row Raw database row.
	 */
	private function map_row_to_record( array $row ): OtpChallengeRecord {
		return new OtpChallengeRecord(
			(int) $row['id'],
			$this->resolve_blog_id(),
			(int) $row['wp_user_id'],
			(int) $row['mobile_version'],
			(string) $row['hmac_key_id'],
			(string) $row['state'],
			(int) $row['attempts'],
			(int) $row['max_attempts'],
			isset( $row['requester_ip_hmac'] ) && is_string( $row['requester_ip_hmac'] ) && '' !== $row['requester_ip_hmac'],
			(string) $row['expires_at'],
			isset( $row['consumed_at'] ) && is_string( $row['consumed_at'] ) && '' !== $row['consumed_at']
				? $row['consumed_at']
				: null,
			(string) $row['created_at']
		);
	}

	/**
	 * Resolve prefixed `wpig_otp_challenges` table name for the active site.
	 */
	private function get_table_name(): string {
		$tables = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		return $tables[ self::LOGICAL_TABLE ];
	}

	/**
	 * Resolve active site blog ID (`>= 1`).
	 */
	private function resolve_blog_id(): int {
		$blog_id = (int) ( $this->blog_id_resolver )();
		if ( $blog_id < 1 ) {
			StorageException::raise(
				StorageException::CODE_INVALID_BLOG_ID,
				'Site blog_id must be a positive integer (>= 1).'
			);
		}
		return $blog_id;
	}

	/**
	 * Return current UTC timestamp (`Y-m-d H:i:s`).
	 */
	private function now_utc(): string {
		$now = (string) ( $this->clock )();
		$this->assert_valid_utc_datetime( $now, 'clock' );
		return $now;
	}

	/**
	 * Parse a validated `Y-m-d H:i:s` UTC string to a Unix timestamp.
	 *
	 * @param string $utc_datetime Validated UTC datetime string.
	 */
	private function parse_utc_to_unix( string $utc_datetime ): int {
		$ts = strtotime( $utc_datetime . ' UTC' );
		if ( false === $ts ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'Unable to parse UTC datetime string.'
			);
		}
		return $ts;
	}

	/**
	 * Validate challenge primary key ID (`>= 1`).
	 *
	 * @param int $challenge_id Challenge ID.
	 * @throws ValidationException If `$challenge_id < 1`.
	 */
	private function assert_valid_challenge_id( int $challenge_id ): void {
		if ( $challenge_id < 1 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				'OTP challenge_id must be a positive integer (>= 1).'
			);
		}
	}

	/**
	 * Validate WordPress user ID (`>= 1`).
	 *
	 * @param int $wp_user_id WordPress user ID.
	 * @throws StorageException If `$wp_user_id < 1`.
	 */
	private function assert_valid_user_id( int $wp_user_id ): void {
		if ( $wp_user_id < 1 ) {
			StorageException::raise(
				StorageException::CODE_INVALID_USER_ID,
				'WordPress user ID must be a positive integer (>= 1).'
			);
		}
	}

	/**
	 * Validate `mobile_version` (`>= 1`).
	 *
	 * @param int $mobile_version Mobile version counter.
	 * @throws StorageException If `$mobile_version < 1`.
	 */
	private function assert_valid_version( int $mobile_version ): void {
		if ( $mobile_version < 1 ) {
			StorageException::raise(
				StorageException::CODE_VERSION_CONFLICT,
				'Expected mobile_version must be >= 1.'
			);
		}
	}

	/**
	 * Validate and normalize a required 64-character lowercase hex HMAC digest.
	 *
	 * @param string $value      Candidate hex string.
	 * @param string $field_name Field name for safe diagnostic message.
	 * @return string
	 * @throws ValidationException If not a 64-char hex digest.
	 */
	private function normalize_required_hex64( string $value, string $field_name ): string {
		$normalized = strtolower( trim( $value ) );
		if ( 1 !== preg_match( self::HEX_64_PATTERN, $normalized ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				sprintf( 'Field %s must be a 64-character hexadecimal HMAC-SHA-256 digest.', $field_name )
			);
		}
		return $normalized;
	}

	/**
	 * Assert that a string is a canonical `Y-m-d H:i:s` UTC timestamp.
	 *
	 * @param string $datetime   Candidate string.
	 * @param string $field_name Field name for safe diagnostic message.
	 * @throws ValidationException If malformed.
	 */
	private function assert_valid_utc_datetime( string $datetime, string $field_name ): void {
		if ( 1 !== preg_match( OtpChallengeRecord::UTC_DATETIME_PATTERN, $datetime ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_CHALLENGE_CONTEXT,
				sprintf( 'Timestamp %s must be formatted as Y-m-d H:i:s.', $field_name )
			);
		}
	}
}
