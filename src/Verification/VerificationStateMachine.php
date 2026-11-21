<?php
/**
 * Explicit fail-closed state machine for verification attempts (`wpig_verifications`)
 * and profile verification freshness (`wpig_profiles.identity_state`).
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use WPIG\Security\ValidationException;
use WPIG\Storage\ProfileRecord;
use WPIG\Storage\StorageException;

/**
 * Reconciles verification attempt states and profile identity states with the
 * P01 database schema (`wpig_verifications.state`, `wpig_profiles.identity_state`).
 *
 * Security Invariants (Section 3):
 * - A `PENDING` attempt cannot directly establish a `BOUND` identity.
 * - Terminal failure states (`REJECTED`, `UNAVAILABLE`, `INVALID_INPUT`, `EXPIRED`)
 *   cannot transition to `VERIFIED`; a new verification attempt must be created.
 * - `EXPIRED` evidence cannot transition back to `VERIFIED`.
 * - Any unrecognized state or disallowed state transition fails closed.
 */
final class VerificationStateMachine {

	public const STATE_UNVERIFIED      = ProfileRecord::STATE_UNVERIFIED;
	public const STATE_PENDING         = ProfileRecord::STATE_PENDING;
	public const STATE_VERIFIED        = ProfileRecord::STATE_VERIFIED;
	public const STATE_REJECTED        = ProfileRecord::STATE_REJECTED;
	public const STATE_UNAVAILABLE     = ProfileRecord::STATE_UNAVAILABLE;
	public const STATE_INVALID_INPUT   = ProfileRecord::STATE_INVALID_INPUT;
	public const STATE_EXPIRED         = ProfileRecord::STATE_EXPIRED;
	public const STATE_REVIEW_REQUIRED = ProfileRecord::STATE_REVIEW_REQUIRED;

	/**
	 * Valid states for rows in `wpig_verifications.state` (`SchemaDefinition` §4.2).
	 *
	 * @var list<string>
	 */
	public const ATTEMPT_STATES = array(
		self::STATE_PENDING,
		self::STATE_VERIFIED,
		self::STATE_REJECTED,
		self::STATE_UNAVAILABLE,
		self::STATE_INVALID_INPUT,
		self::STATE_EXPIRED,
		self::STATE_REVIEW_REQUIRED,
	);

	/**
	 * Valid states for `wpig_profiles.identity_state` (`SchemaDefinition` §4.1).
	 *
	 * @var list<string>
	 */
	public const PROFILE_IDENTITY_STATES = array(
		self::STATE_UNVERIFIED,
		self::STATE_PENDING,
		self::STATE_VERIFIED,
		self::STATE_REJECTED,
		self::STATE_UNAVAILABLE,
		self::STATE_INVALID_INPUT,
		self::STATE_EXPIRED,
		self::STATE_REVIEW_REQUIRED,
	);

	/**
	 * Allowed state transitions for an individual `wpig_verifications` attempt row.
	 *
	 * Once an attempt completes as `REJECTED`, `UNAVAILABLE`, `INVALID_INPUT`, or `EXPIRED`,
	 * it is immutable and can never transition to `VERIFIED`.
	 * A `VERIFIED` attempt row can later transition only to `EXPIRED` (when freshness TTL passes
	 * or versions are superseded) or `REVIEW_REQUIRED` (under administrative review/hold).
	 *
	 * @var array<string,list<string>>
	 */
	private const ALLOWED_ATTEMPT_TRANSITIONS = array(
		self::STATE_PENDING         => array(
			self::STATE_VERIFIED,
			self::STATE_REJECTED,
			self::STATE_UNAVAILABLE,
			self::STATE_INVALID_INPUT,
			self::STATE_EXPIRED,
			self::STATE_REVIEW_REQUIRED,
		),
		self::STATE_VERIFIED        => array(
			self::STATE_EXPIRED,
			self::STATE_REVIEW_REQUIRED,
		),
		self::STATE_REVIEW_REQUIRED => array(
			self::STATE_REJECTED,
			self::STATE_EXPIRED,
		),
		self::STATE_REJECTED        => array(),
		self::STATE_UNAVAILABLE     => array(),
		self::STATE_INVALID_INPUT   => array(),
		self::STATE_EXPIRED         => array(),
	);

	/**
	 * Check whether a state is a valid `wpig_verifications.state` value.
	 *
	 * @param string $state Candidate state string.
	 */
	public static function is_valid_attempt_state( string $state ): bool {
		return in_array( $state, self::ATTEMPT_STATES, true );
	}

	/**
	 * Assert that a state is a valid `wpig_verifications.state` value.
	 *
	 * @param string $state Candidate state string.
	 * @throws ValidationException If the state is invalid.
	 */
	public static function assert_valid_attempt_state( string $state ): void {
		if ( ! self::is_valid_attempt_state( $state ) ) {
			ValidationException::raise(
				ValidationException::CODE_INVALID_AUDIT_METADATA,
				'Invalid verification attempt state.'
			);
		}
	}

	/**
	 * Check whether a verification attempt row is permitted to transition from `$from_state` to `$to_state`.
	 *
	 * @param string $from_state Current persisted state on `wpig_verifications`.
	 * @param string $to_state   Requested target state.
	 */
	public static function can_transition_attempt( string $from_state, string $to_state ): bool {
		if ( ! self::is_valid_attempt_state( $from_state ) || ! self::is_valid_attempt_state( $to_state ) ) {
			return false;
		}

		$allowed = self::ALLOWED_ATTEMPT_TRANSITIONS[ $from_state ] ?? array();
		return in_array( $to_state, $allowed, true );
	}

	/**
	 * Assert that a verification attempt row can transition from `$from_state` to `$to_state`.
	 *
	 * @param string $from_state Current persisted state.
	 * @param string $to_state   Requested target state.
	 * @throws StorageException If the state transition violates domain invariants.
	 */
	public static function assert_can_transition_attempt( string $from_state, string $to_state ): void {
		if ( ! self::can_transition_attempt( $from_state, $to_state ) ) {
			StorageException::raise(
				StorageException::CODE_UNAUTHORIZED_BINDING_TRANSITION,
				sprintf(
					'Disallowed verification attempt state transition from %s to %s.',
					$from_state,
					$to_state
				)
			);
		}
	}

	/**
	 * Determine whether a verification state is terminal (cannot return to `PENDING` or `VERIFIED`).
	 *
	 * @param string $state Verification state.
	 */
	public static function is_terminal_failure_state( string $state ): bool {
		return in_array(
			$state,
			array(
				self::STATE_REJECTED,
				self::STATE_UNAVAILABLE,
				self::STATE_INVALID_INPUT,
				self::STATE_EXPIRED,
			),
			true
		);
	}

	/**
	 * Determine whether a verification state is eligible to issue binding authority
	 * when combined with freshness, version, subject HMAC, and consent checks.
	 *
	 * Only `STATE_VERIFIED` can ever return `true`.
	 *
	 * @param string $state Verification state.
	 */
	public static function can_authorize_binding( string $state ): bool {
		return self::STATE_VERIFIED === $state;
	}
}
