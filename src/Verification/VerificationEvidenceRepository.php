<?php
/**
 * Persistence repository for `wpig_verifications` verification attempt and evidence records.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use wpdb;
use WPIG\Audit\AuditService;
use WPIG\Security\ValidationException;
use WPIG\Storage\SchemaDefinition;
use WPIG\Storage\StorageException;

/**
 * Manages persisted verification attempts and authoritative verification evidence
 * in `{$wpdb->prefix}wpig_verifications` (Section 5 & Finding P01-REV-001).
 *
 * Security & Concurrency Invariants:
 * - Uses prepared SQL statements and `$wpdb->prefix . 'wpig_verifications'` exclusively.
 * - Enforces `VerificationStateMachine` state transitions inside `SELECT ... FOR UPDATE` transactions.
 * - Enforces `uq_wpig_verifications_idempotency` (`idempotency_key` `CHAR(64)`) to prevent
 *   duplicate billable provider calls.
 * - Never stores raw provider request/response payloads or plaintext PII (`DS-3`, `DS-4`).
 */
final class VerificationEvidenceRepository {

	/**
	 * Unprefixed logical table name in `SchemaDefinition`.
	 */
	public const LOGICAL_TABLE = 'wpig_verifications';

	/**
	 * WordPress database abstraction instance.
	 *
	 * @var wpdb
	 */
	private wpdb $wpdb;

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
	 * Transaction nesting depth counter.
	 *
	 * @var int
	 */
	private int $transaction_depth = 0;

	/**
	 * Constructor.
	 *
	 * @param wpdb          $wpdb             WordPress database object.
	 * @param callable|null $clock            Optional UTC clock (`fn(): string`).
	 * @param callable|null $blog_id_resolver Optional blog ID resolver (`fn(): int`).
	 * @phpstan-param (callable():string)|null $clock
	 * @phpstan-param (callable():int)|null    $blog_id_resolver
	 */
	public function __construct(
		wpdb $wpdb,
		?callable $clock = null,
		?callable $blog_id_resolver = null
	) {
		$this->wpdb             = $wpdb;
		$this->clock            = $clock ?? static fn(): string => gmdate( 'Y-m-d H:i:s' );
		$this->blog_id_resolver = $blog_id_resolver ?? static function (): int {
			if ( function_exists( 'get_current_blog_id' ) ) {
				return max( 1, (int) get_current_blog_id() );
			}
			return 1;
		};
	}

	/**
	 * Deterministically compute a 64-character lowercase hex `idempotency_key` for a verification attempt.
	 *
	 * @param int    $blog_id          Site blog ID (`>= 1`).
	 * @param int    $wp_user_id       WordPress user ID (`>= 1`).
	 * @param string $operation        Operation slug (`VerificationOperation::*`).
	 * @param int    $identity_version Captured `identity_version` (`>= 1`).
	 * @param int    $mobile_version   Captured `mobile_version` (`>= 1`).
	 * @param int    $card_version     Captured `card_version` (`>= 1`).
	 * @param string $subject_hmac     64-char hex subject HMAC (or `'none'` for `card_match`).
	 * @param string $attempt_token    Client/request idempotency token or correlation ID (`[A-Za-z0-9._:-]{1,64}`).
	 * @return string 64-character lowercase hexadecimal SHA-256 digest.
	 * @throws ValidationException If any component is invalid.
	 */
	public static function build_idempotency_key(
		int $blog_id,
		int $wp_user_id,
		string $operation,
		int $identity_version,
		int $mobile_version,
		int $card_version,
		string $subject_hmac,
		string $attempt_token
	): string {
		VerificationOperation::assert_valid( $operation );

		if ( $blog_id < 1 || $wp_user_id < 1 || $identity_version < 1 || $mobile_version < 1 || $card_version < 1 ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Idempotency key identifiers and versions must be >= 1.'
			);
		}

		$trimmed_token = trim( $attempt_token );
		if ( 1 !== preg_match( '/^[A-Za-z0-9._:-]{1,64}$/', $trimmed_token ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Idempotency attempt_token must match [A-Za-z0-9._:-]{1,64}.'
			);
		}

		$normalized_subject = 'none';
		if ( '' !== $subject_hmac && 'none' !== $subject_hmac ) {
			if ( 1 !== preg_match( '/^[0-9a-f]{64}$/', $subject_hmac ) ) {
				ValidationException::raise(
					ValidationException::CODE_INVALID_AUDIT_METADATA,
					'Idempotency subject_hmac must be a 64-character lowercase hex digest.'
				);
			}
			$normalized_subject = $subject_hmac;
		}

		$canonical = sprintf(
			'wpig:v1:idempotency|%d|%d|%s|%d|%d|%d|%s|%s',
			$blog_id,
			$wp_user_id,
			$operation,
			$identity_version,
			$mobile_version,
			$card_version,
			$normalized_subject,
			$trimmed_token
		);

		return hash( 'sha256', $canonical );
	}

	/**
	 * Create a new `PENDING` verification attempt row in `wpig_verifications` (Phase A of 2-phase pattern).
	 *
	 * @param int         $wp_user_id       Target WordPress user ID (`>= 1`).
	 * @param int         $identity_version Captured `identity_version` (`>= 1`).
	 * @param int         $mobile_version   Captured `mobile_version` (`>= 1`).
	 * @param int         $card_version     Captured `card_version` (`>= 1`).
	 * @param string      $operation        Operation slug (`VerificationOperation::*`).
	 * @param string      $provider         Provider slug (`[a-z0-9_]{2,32}`).
	 * @param string      $idempotency_key  64-char hex idempotency key (`uq_wpig_verifications_idempotency`).
	 * @param string|null $subject_hmac     Required 64-char hex subject HMAC for `shahkar`/`otp_*`.
	 * @param string|null $requested_at_utc Optional UTC timestamp override (`Y-m-d H:i:s`).
	 * @return VerificationEvidenceRecord Newly inserted `PENDING` attempt record.
	 * @throws ValidationException If operation, provider, idempotency key, or subject HMAC is invalid.
	 * @throws StorageException    If a duplicate `idempotency_key` exists or database insert fails.
	 */
	public function create_pending_attempt(
		int $wp_user_id,
		int $identity_version,
		int $mobile_version,
		int $card_version,
		string $operation,
		string $provider,
		string $idempotency_key,
		?string $subject_hmac = null,
		?string $requested_at_utc = null
	): VerificationEvidenceRecord {
		if ( $wp_user_id < 1 || $identity_version < 1 || $mobile_version < 1 || $card_version < 1 ) {
			StorageException::raise(
				StorageException::CODE_INVALID_USER_ID,
				'Verification attempt user ID and version counters must be >= 1.'
			);
		}

		VerificationOperation::assert_valid( $operation );

		$clean_provider = strtolower( trim( $provider ) );
		if ( 1 !== preg_match( '/^[a-z0-9_]{2,32}$/', $clean_provider ) || 'none' === $clean_provider ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Verification provider slug must match [a-z0-9_]{2,32} and cannot be "none".'
			);
		}

		$clean_idem = strtolower( trim( $idempotency_key ) );
		if ( 1 !== preg_match( '/^[0-9a-f]{64}$/', $clean_idem ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Verification idempotency_key must be a 64-character lowercase hex digest.'
			);
		}

		$clean_subject = null;
		if ( null !== $subject_hmac && '' !== $subject_hmac ) {
			if ( 1 !== preg_match( '/^[0-9a-f]{64}$/', $subject_hmac ) ) {
				ValidationException::raise(
					ValidationException::CODE_INVALID_AUDIT_METADATA,
					'Verification subject_hmac must be a 64-character lowercase hex digest.'
				);
			}
			$clean_subject = $subject_hmac;
		} elseif ( VerificationOperation::requires_subject_hmac( $operation ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				sprintf( 'Verification operation "%s" requires a 64-character hex subject_hmac.', $operation )
			);
		}

		$now_utc = $requested_at_utc ?? $this->now_utc();
		$table   = $this->get_table_name();
		$wpdb    = $this->wpdb;

		return $this->run_in_transaction(
			function () use (
				$wpdb,
				$table,
				$wp_user_id,
				$identity_version,
				$mobile_version,
				$card_version,
				$clean_subject,
				$clean_idem,
				$operation,
				$clean_provider,
				$now_utc
			): VerificationEvidenceRecord {
				// Pre-check idempotency key collision inside transaction.
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$existing_id = $wpdb->get_var(
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
						"SELECT id FROM `{$table}` WHERE idempotency_key = %s LIMIT 1",
						$clean_idem
					)
				);

				if ( null !== $existing_id ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Duplicate verification attempt blocked by idempotency_key constraint.'
					);
				}

				$data = array(
					'wp_user_id'         => $wp_user_id,
					'identity_version'   => $identity_version,
					'mobile_version'     => $mobile_version,
					'card_version'       => $card_version,
					'subject_hmac'       => $clean_subject,
					'idempotency_key'    => $clean_idem,
					'operation'          => $operation,
					'provider'           => $clean_provider,
					'state'              => VerificationStateMachine::STATE_PENDING,
					'safe_error_code'    => null,
					'http_status'        => null,
					'provider_reference' => null,
					'latency_ms'         => null,
					'requested_at'       => $now_utc,
					'completed_at'       => null,
					'expires_at'         => null,
				);

				$suppressed = $wpdb->suppress_errors( true );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$inserted = $wpdb->insert( $table, $data );
				$wpdb->suppress_errors( $suppressed );

				if ( 1 !== $inserted ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Failed to insert pending verification attempt (duplicate idempotency_key or DB error).'
					);
				}

				$insert_id = (int) $wpdb->insert_id;
				$created   = $this->find_by_id( $insert_id );
				if ( null === $created ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Failed to load newly created pending verification attempt.'
					);
				}

				return $created;
			}
		);
	}

	/**
	 * Complete an in-flight `shahkar` verification attempt using a validated `ShahkarMatchResult` (Phase B).
	 *
	 * Security Invariants:
	 * - Acquires a `SELECT ... FOR UPDATE` row lock on `wpig_verifications`.
	 * - Verifies `$expected_user_id`, `operation === 'shahkar'`, and `$result->provider_slug === $row['provider']`.
	 * - Enforces `VerificationStateMachine::assert_can_transition_attempt($current_state, $result->target_state)`.
	 * - If the current profile version has moved past the attempt's `(identity_version, mobile_version)`,
	 *   callers can pass `$current_profile_identity_version` / `$current_profile_mobile_version` so stale
	 *   in-flight responses fail closed to `STATE_EXPIRED` (`VERSION_SUPERSEDED`) instead of `STATE_VERIFIED`!
	 *
	 * @param int                $verification_id                  Primary key ID in `wpig_verifications`.
	 * @param int                $expected_user_id                 Expected WordPress user ID (`>= 1`).
	 * @param ShahkarMatchResult $result                           Validated provider-neutral Shahkar result.
	 * @param string|null        $expires_at_utc                   Optional UTC evidence expiration timestamp (`Y-m-d H:i:s`).
	 * @param int|null           $current_profile_identity_version Optional live profile `identity_version` to detect mid-flight edits.
	 * @param int|null           $current_profile_mobile_version   Optional live profile `mobile_version` to detect mid-flight edits.
	 * @param string|null        $completed_at_utc                 Optional UTC completion timestamp override.
	 * @return VerificationEvidenceRecord Updated evidence record.
	 * @throws StorageException    If row is missing, wrong user/operation/provider, or transition is disallowed.
	 * @throws ValidationException If timestamps are invalid.
	 */
	public function complete_shahkar_attempt(
		int $verification_id,
		int $expected_user_id,
		ShahkarMatchResult $result,
		?string $expires_at_utc = null,
		?int $current_profile_identity_version = null,
		?int $current_profile_mobile_version = null,
		?string $completed_at_utc = null
	): VerificationEvidenceRecord {
		$target_state    = $result->target_state;
		$safe_error_code = VerificationFailureCategory::NONE === $result->failure_category
			? null
			: $result->failure_category;

		return $this->run_in_transaction(
			function () use (
				$verification_id,
				$expected_user_id,
				$result,
				$target_state,
				$safe_error_code,
				$expires_at_utc,
				$current_profile_identity_version,
				$current_profile_mobile_version,
				$completed_at_utc
			): VerificationEvidenceRecord {
				$row = $this->fetch_raw_row_by_id( $verification_id, true );
				if ( null === $row ) {
					StorageException::raise(
						StorageException::CODE_PROFILE_NOT_FOUND,
						'Verification attempt record was not found.'
					);
				}

				if ( (int) $row['wp_user_id'] !== $expected_user_id ) {
					StorageException::raise(
						StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
						'Verification attempt user ID does not match expected user.'
					);
				}

				if ( VerificationOperation::SHAHKAR !== (string) $row['operation'] ) {
					StorageException::raise(
						StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
						'Cannot complete non-shahkar attempt with ShahkarMatchResult.'
					);
				}

				if ( $result->provider_slug !== (string) $row['provider'] ) {
					StorageException::raise(
						StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
						'ShahkarMatchResult provider_slug does not match the recorded attempt provider.'
					);
				}

				$resolved_state = $target_state;
				$resolved_error = $safe_error_code;

				// Section 3 Invariant: If profile identity_version or mobile_version changed while the Shahkar call was in flight,
				// a positive provider response is already stale and must transition to EXPIRED (VERSION_SUPERSEDED), never VERIFIED.
				if (
					( null !== $current_profile_identity_version && (int) $row['identity_version'] !== $current_profile_identity_version )
					|| ( null !== $current_profile_mobile_version && (int) $row['mobile_version'] !== $current_profile_mobile_version )
				) {
					$resolved_state = VerificationStateMachine::STATE_EXPIRED;
					$resolved_error = VerificationFailureCategory::VERSION_SUPERSEDED;
				}

				$current_state = (string) $row['state'];
				VerificationStateMachine::assert_can_transition_attempt( $current_state, $resolved_state );

				$effective_expires = VerificationStateMachine::STATE_VERIFIED === $resolved_state
					? $expires_at_utc
					: null;

				return $this->update_attempt_row(
					$verification_id,
					$current_state,
					$resolved_state,
					$resolved_error,
					$result->http_status,
					$result->provider_reference,
					$result->latency_ms,
					$completed_at_utc ?? $this->now_utc(),
					$effective_expires
				);
			}
		);
	}

	/**
	 * Transition an existing verification attempt row to a validated target state (`VERIFIED`, `REJECTED`,
	 * `UNAVAILABLE`, `INVALID_INPUT`, `EXPIRED`, `REVIEW_REQUIRED`).
	 *
	 * @param int         $verification_id    Primary key ID in `wpig_verifications`.
	 * @param int         $expected_user_id   Expected WordPress user ID (`>= 1`).
	 * @param string      $expected_operation Expected `VerificationOperation::*` constant.
	 * @param string      $target_state       Target `VerificationStateMachine::STATE_*` constant.
	 * @param string|null $safe_error_code    Required for non-VERIFIED states; must be `null` for `VERIFIED`.
	 * @param int|null    $http_status        Optional HTTP status code (`100..599`).
	 * @param string|null $provider_reference Optional sanitized provider reference (`[A-Za-z0-9._:-]{1,128}`).
	 * @param int|null    $latency_ms         Optional duration in milliseconds.
	 * @param string|null $expires_at_utc     Optional UTC expiry timestamp (allowed only for `VERIFIED`).
	 * @param string|null $completed_at_utc   Optional UTC completion timestamp override.
	 * @return VerificationEvidenceRecord
	 * @throws ValidationException If error code or metadata violates domain invariants.
	 * @throws StorageException    If row is missing, mismatched, or transition is disallowed.
	 */
	public function transition_attempt_state(
		int $verification_id,
		int $expected_user_id,
		string $expected_operation,
		string $target_state,
		?string $safe_error_code = null,
		?int $http_status = null,
		?string $provider_reference = null,
		?int $latency_ms = null,
		?string $expires_at_utc = null,
		?string $completed_at_utc = null
	): VerificationEvidenceRecord {
		VerificationOperation::assert_valid( $expected_operation );
		VerificationStateMachine::assert_valid_attempt_state( $target_state );

		if ( VerificationStateMachine::STATE_VERIFIED === $target_state ) {
			if ( null !== $safe_error_code && VerificationFailureCategory::NONE !== $safe_error_code ) {
				ValidationException::raise(
					ValidationException::CODE_INVALID_AUDIT_METADATA,
					'VERIFIED evidence record cannot carry a failure safe_error_code.'
				);
			}
			$clean_error = null;
		} else {
			if ( null === $safe_error_code || '' === trim( $safe_error_code ) || VerificationFailureCategory::NONE === $safe_error_code ) {
				ValidationException::raise(
					ValidationException::CODE_INVALID_AUDIT_METADATA,
					'Non-VERIFIED attempt completion requires a non-NONE failure category.'
				);
			}
			VerificationFailureCategory::assert_valid( $safe_error_code );
			$clean_error = $safe_error_code;
		}

		$clean_ref = null;
		if ( null !== $provider_reference && '' !== trim( $provider_reference ) ) {
			$trimmed = trim( $provider_reference );
			if ( 1 !== preg_match( '/^[A-Za-z0-9._:-]{1,128}$/', $trimmed ) ) {
				ValidationException::raise(
					ValidationException::CODE_INVALID_AUDIT_METADATA,
					'Provider reference must match [A-Za-z0-9._:-]{1,128}.'
				);
			}
			AuditService::assert_no_sensitive_string( $trimmed );
			$clean_ref = $trimmed;
		}

		return $this->run_in_transaction(
			function () use (
				$verification_id,
				$expected_user_id,
				$expected_operation,
				$target_state,
				$clean_error,
				$http_status,
				$clean_ref,
				$latency_ms,
				$expires_at_utc,
				$completed_at_utc
			): VerificationEvidenceRecord {
				$row = $this->fetch_raw_row_by_id( $verification_id, true );
				if ( null === $row ) {
					StorageException::raise(
						StorageException::CODE_PROFILE_NOT_FOUND,
						'Verification attempt record was not found.'
					);
				}

				if ( (int) $row['wp_user_id'] !== $expected_user_id || (string) $row['operation'] !== $expected_operation ) {
					StorageException::raise(
						StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
						'Verification attempt user ID or operation does not match expected target.'
					);
				}

				$current_state = (string) $row['state'];
				VerificationStateMachine::assert_can_transition_attempt( $current_state, $target_state );

				$effective_expires = VerificationStateMachine::STATE_VERIFIED === $target_state
					? $expires_at_utc
					: ( isset( $row['expires_at'] ) && is_string( $row['expires_at'] ) ? $row['expires_at'] : null );

				$effective_completed = isset( $row['completed_at'] ) && is_string( $row['completed_at'] ) && '' !== $row['completed_at']
					? $row['completed_at']
					: ( $completed_at_utc ?? $this->now_utc() );

				return $this->update_attempt_row(
					$verification_id,
					$current_state,
					$target_state,
					$clean_error,
					$http_status ?? ( isset( $row['http_status'] ) ? (int) $row['http_status'] : null ),
					$clean_ref ?? ( isset( $row['provider_reference'] ) && is_string( $row['provider_reference'] ) ? $row['provider_reference'] : null ),
					$latency_ms ?? ( isset( $row['latency_ms'] ) ? (int) $row['latency_ms'] : null ),
					$effective_completed,
					$effective_expires
				);
			}
		);
	}

	/**
	 * Find a verification evidence record by primary key ID.
	 *
	 * @param int $id Primary key ID (`>= 1`).
	 * @return VerificationEvidenceRecord|null
	 */
	public function find_by_id( int $id ): ?VerificationEvidenceRecord {
		if ( $id < 1 ) {
			return null;
		}

		$row = $this->fetch_raw_row_by_id( $id, false );
		return null !== $row ? $this->map_row_to_record( $row ) : null;
	}

	/**
	 * Find the latest fresh, authoritative `VERIFIED` Shahkar evidence record for a user,
	 * matching `(wp_user_id, identity_version, mobile_version, national_code_hmac)` as of `$now_utc`.
	 *
	 * @param int         $wp_user_id         WordPress user ID (`>= 1`).
	 * @param int         $identity_version   Required `identity_version` (`>= 1`).
	 * @param int         $mobile_version     Required `mobile_version` (`>= 1`).
	 * @param string      $national_code_hmac Required 64-char hex `national_code_hmac`.
	 * @param string|null $now_utc            Optional UTC timestamp (`Y-m-d H:i:s`).
	 * @return VerificationEvidenceRecord|null
	 */
	public function find_latest_fresh_shahkar_evidence(
		int $wp_user_id,
		int $identity_version,
		int $mobile_version,
		string $national_code_hmac,
		?string $now_utc = null
	): ?VerificationEvidenceRecord {
		if (
			$wp_user_id < 1
			|| $identity_version < 1
			|| $mobile_version < 1
			|| 1 !== preg_match( '/^[0-9a-f]{64}$/', $national_code_hmac )
		) {
			return null;
		}

		$now            = $now_utc ?? $this->now_utc();
		$active_blog_id = $this->resolve_blog_id();
		$table          = $this->get_table_name();
		$wpdb           = $this->wpdb;

		// Uses idx_wpig_verifications_user_op (wp_user_id, operation, identity_version, state).
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT * FROM `{$table}`
				WHERE wp_user_id = %d
				  AND operation = %s
				  AND identity_version = %d
				  AND state = %s
				ORDER BY id DESC
				LIMIT 10",
				$wp_user_id,
				VerificationOperation::SHAHKAR,
				$identity_version,
				VerificationStateMachine::STATE_VERIFIED
			),
			ARRAY_A
		);

		if ( ! is_array( $rows ) ) {
			return null;
		}

		foreach ( $rows as $row ) {
			/**
			 * Raw row from wpig_verifications.
			 *
			 * @var array<string,mixed> $row
			 */
			$record = $this->map_row_to_record( $row );
			if (
				$record->is_valid_authoritative_shahkar_evidence_for(
					$active_blog_id,
					$wp_user_id,
					$identity_version,
					$mobile_version,
					$national_code_hmac,
					$now
				)
			) {
				return $record;
			}
		}

		return null;
	}

	/**
	 * Check whether an in-flight `PENDING` attempt already exists for `(operation, subject_hmac)`
	 * requested at or after `$since_utc` (uses `idx_wpig_verifications_inflight`).
	 *
	 * Prevents concurrent duplicate paid provider inquiries for the same national code or mobile.
	 *
	 * @param string $operation    Operation slug (`VerificationOperation::*`).
	 * @param string $subject_hmac 64-char hex subject HMAC.
	 * @param string $since_utc    UTC cutoff timestamp (`Y-m-d H:i:s`).
	 */
	public function has_inflight_attempt(
		string $operation,
		string $subject_hmac,
		string $since_utc
	): bool {
		if (
			! VerificationOperation::is_valid( $operation )
			|| 1 !== preg_match( '/^[0-9a-f]{64}$/', $subject_hmac )
		) {
			return false;
		}

		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$found_id = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT id FROM `{$table}`
				WHERE operation = %s
				  AND subject_hmac = %s
				  AND state = %s
				  AND requested_at >= %s
				LIMIT 1",
				$operation,
				$subject_hmac,
				VerificationStateMachine::STATE_PENDING,
				$since_utc
			)
		);

		return null !== $found_id;
	}

	/**
	 * Execute a callback inside a short database transaction (`START TRANSACTION` ... `COMMIT`/`ROLLBACK`).
	 *
	 * @template T
	 * @param callable():T $callback Transactional callback.
	 * @return T
	 * @throws \Throwable Re-throws after rolling back.
	 */
	public function run_in_transaction( callable $callback ): mixed {
		$is_outermost = 0 === $this->transaction_depth;
		if ( $is_outermost ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$started = $this->wpdb->query( 'START TRANSACTION' );
			if ( false === $started ) {
				StorageException::raise(
					StorageException::CODE_DATABASE_ERROR,
					'Unable to start database transaction on wpig_verifications.'
				);
			}
		}

		++$this->transaction_depth;

		try {
			$result = $callback();
			--$this->transaction_depth;

			if ( $is_outermost ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$committed = $this->wpdb->query( 'COMMIT' );
				if ( false === $committed ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Unable to commit database transaction on wpig_verifications.'
					);
				}
			}

			return $result;
		} catch ( \Throwable $e ) {
			--$this->transaction_depth;

			if ( $is_outermost ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$this->wpdb->query( 'ROLLBACK' );
			}

			throw $e;
		}
	}

	/**
	 * Update an existing `wpig_verifications` row with optimistic/pessimistic state check.
	 *
	 * @param int         $verification_id    Primary key ID.
	 * @param string      $expected_state     Current state verified under lock.
	 * @param string      $target_state       New state.
	 * @param string|null $safe_error_code    Optional normalized error code.
	 * @param int|null    $http_status        Optional HTTP status code.
	 * @param string|null $provider_reference Optional sanitized provider reference.
	 * @param int|null    $latency_ms         Optional latency in milliseconds.
	 * @param string      $completed_at_utc   UTC completion timestamp.
	 * @param string|null $expires_at_utc     Optional UTC expiry timestamp.
	 * @return VerificationEvidenceRecord
	 * @throws StorageException On concurrent state change or DB error.
	 */
	private function update_attempt_row(
		int $verification_id,
		string $expected_state,
		string $target_state,
		?string $safe_error_code,
		?int $http_status,
		?string $provider_reference,
		?int $latency_ms,
		string $completed_at_utc,
		?string $expires_at_utc
	): VerificationEvidenceRecord {
		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		if ( null === $expires_at_utc ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$updated = $wpdb->query(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"UPDATE `{$table}`
					SET state = %s,
					    safe_error_code = %s,
					    http_status = %d,
					    provider_reference = %s,
					    latency_ms = %d,
					    completed_at = %s,
					    expires_at = NULL
					WHERE id = %d AND state = %s",
					$target_state,
					$safe_error_code,
					$http_status,
					$provider_reference,
					$latency_ms,
					$completed_at_utc,
					$verification_id,
					$expected_state
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$updated = $wpdb->query(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"UPDATE `{$table}`
					SET state = %s,
					    safe_error_code = %s,
					    http_status = %d,
					    provider_reference = %s,
					    latency_ms = %d,
					    completed_at = %s,
					    expires_at = %s
					WHERE id = %d AND state = %s",
					$target_state,
					$safe_error_code,
					$http_status,
					$provider_reference,
					$latency_ms,
					$completed_at_utc,
					$expires_at_utc,
					$verification_id,
					$expected_state
				)
			);
		}

		if ( false === $updated || 1 !== (int) $updated ) {
			StorageException::raise(
				StorageException::CODE_VERSION_CONFLICT,
				'Failed to update verification attempt state due to concurrent modification.'
			);
		}

		$reloaded = $this->fetch_raw_row_by_id( $verification_id, false );
		if ( null === $reloaded ) {
			StorageException::raise(
				StorageException::CODE_DATABASE_ERROR,
				'Failed to reload verification evidence record after state update.'
			);
		}

		return $this->map_row_to_record( $reloaded );
	}

	/**
	 * Fetch a raw `wpig_verifications` row by primary key ID, optionally with `FOR UPDATE`.
	 *
	 * @param int  $id         Primary key ID.
	 * @param bool $for_update Whether to lock row with `FOR UPDATE`.
	 * @return array<string,mixed>|null
	 */
	private function fetch_raw_row_by_id( int $id, bool $for_update ): ?array {
		$table = $this->get_table_name();
		$wpdb  = $this->wpdb;

		if ( $for_update ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"SELECT * FROM `{$table}` WHERE id = %d LIMIT 1 FOR UPDATE",
					$id
				),
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"SELECT * FROM `{$table}` WHERE id = %d LIMIT 1",
					$id
				),
				ARRAY_A
			);
		}

		return is_array( $row ) ? $row : null;
	}

	/**
	 * Map a raw database associative array to an immutable `VerificationEvidenceRecord` DTO.
	 *
	 * @param array<string,mixed> $row Raw database row.
	 */
	private function map_row_to_record( array $row ): VerificationEvidenceRecord {
		return new VerificationEvidenceRecord(
			(int) $row['id'],
			$this->resolve_blog_id(),
			(int) $row['wp_user_id'],
			(int) $row['identity_version'],
			(int) $row['mobile_version'],
			(int) $row['card_version'],
			isset( $row['subject_hmac'] ) && is_string( $row['subject_hmac'] ) && '' !== $row['subject_hmac']
				? $row['subject_hmac']
				: null,
			(string) $row['idempotency_key'],
			(string) $row['operation'],
			(string) $row['provider'],
			(string) $row['state'],
			isset( $row['safe_error_code'] ) && is_string( $row['safe_error_code'] ) && '' !== $row['safe_error_code']
				? $row['safe_error_code']
				: null,
			isset( $row['http_status'] ) && 0 !== (int) $row['http_status']
				? (int) $row['http_status']
				: null,
			isset( $row['provider_reference'] ) && is_string( $row['provider_reference'] ) && '' !== $row['provider_reference']
				? $row['provider_reference']
				: null,
			isset( $row['latency_ms'] )
				? (int) $row['latency_ms']
				: null,
			(string) $row['requested_at'],
			isset( $row['completed_at'] ) && is_string( $row['completed_at'] ) && '' !== $row['completed_at']
				? $row['completed_at']
				: null,
			isset( $row['expires_at'] ) && is_string( $row['expires_at'] ) && '' !== $row['expires_at']
				? $row['expires_at']
				: null
		);
	}

	/**
	 * Resolve the prefixed `wpig_verifications` table name for the active site.
	 */
	private function get_table_name(): string {
		$tables = SchemaDefinition::get_table_names( $this->wpdb->prefix );
		return $tables[ self::LOGICAL_TABLE ];
	}

	/**
	 * Resolve active site blog ID (`>= 1`).
	 */
	private function resolve_blog_id(): int {
		return max( 1, (int) ( $this->blog_id_resolver )() );
	}

	/**
	 * Return current UTC timestamp (`Y-m-d H:i:s`).
	 */
	private function now_utc(): string {
		return (string) ( $this->clock )();
	}
}
