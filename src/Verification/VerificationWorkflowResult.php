<?php
/**
 * Immutable outcome DTO for the internal verification workflow orchestration service.
 *
 * @package WPIG\Verification
 */

declare(strict_types=1);

namespace WPIG\Verification;

use WPIG\Storage\ProfileRecord;

/**
 * Represents the result of a workflow orchestration step (`UNVERIFIED` -> `IDENTITY_BOUND`).
 *
 * Contains only safe, non-sensitive identifiers, logical milestone labels, and sanitized
 * failure categories; never stores raw national codes, mobile numbers, OTP codes, or
 * provider credentials.
 */
final class VerificationWorkflowResult {

	public const MILESTONE_UNVERIFIED       = 'UNVERIFIED';
	public const MILESTONE_MOBILE_VERIFIED  = 'MOBILE_VERIFIED';
	public const MILESTONE_SHAHKAR_PENDING  = 'SHAHKAR_PENDING';
	public const MILESTONE_SHAHKAR_VERIFIED = 'SHAHKAR_VERIFIED';
	public const MILESTONE_IDENTITY_BOUND   = 'IDENTITY_BOUND';

	/**
	 * Whether the workflow step succeeded.
	 *
	 * @var bool
	 */
	public readonly bool $success;

	/**
	 * Logical workflow milestone.
	 *
	 * @var string
	 */
	public readonly string $milestone;

	/**
	 * Persisted verification evidence ID.
	 *
	 * @var int|null
	 */
	public readonly ?int $evidence_id;

	/**
	 * Current or updated profile record.
	 *
	 * @var ProfileRecord|null
	 */
	public readonly ?ProfileRecord $profile;

	/**
	 * Sanitized failure category.
	 *
	 * @var string|null
	 */
	public readonly ?string $failure_category;

	/**
	 * Stable machine-readable error code.
	 *
	 * @var string|null
	 */
	public readonly ?string $error_code;

	/**
	 * Whether existing fresh VERIFIED evidence was reused.
	 *
	 * @var bool
	 */
	public readonly bool $reused_existing_evidence;

	/**
	 * Construct a workflow result DTO.
	 *
	 * @param bool               $success                  Whether the requested workflow step succeeded.
	 * @param string             $milestone                Current logical workflow milestone.
	 * @param int|null           $evidence_id              Persisted `wpig_verifications` ID when applicable.
	 * @param ProfileRecord|null $profile                  Updated or current `ProfileRecord` when available.
	 * @param string|null        $failure_category         Sanitized failure category on failure.
	 * @param string|null        $error_code               Stable machine-readable error code on failure.
	 * @param bool               $reused_existing_evidence Whether an existing fresh VERIFIED evidence record was reused idempotently.
	 */
	public function __construct(
		bool $success,
		string $milestone,
		?int $evidence_id = null,
		?ProfileRecord $profile = null,
		?string $failure_category = null,
		?string $error_code = null,
		bool $reused_existing_evidence = false
	) {
		$this->success                  = $success;
		$this->milestone                = $milestone;
		$this->evidence_id              = $evidence_id;
		$this->profile                  = $profile;
		$this->failure_category         = $failure_category;
		$this->error_code               = $error_code;
		$this->reused_existing_evidence = $reused_existing_evidence;
	}

	/**
	 * Create a successful workflow result.
	 *
	 * @param string             $milestone                Logical workflow milestone.
	 * @param int|null           $evidence_id              Persisted evidence ID.
	 * @param ProfileRecord|null $profile                  Profile record.
	 * @param bool               $reused_existing_evidence Whether existing evidence was reused.
	 * @return self
	 */
	public static function succeeded(
		string $milestone,
		?int $evidence_id = null,
		?ProfileRecord $profile = null,
		bool $reused_existing_evidence = false
	): self {
		return new self(
			true,
			$milestone,
			$evidence_id,
			$profile,
			null,
			null,
			$reused_existing_evidence
		);
	}

	/**
	 * Create a failed workflow result with sanitized error metadata.
	 *
	 * @param string             $milestone        Logical workflow milestone.
	 * @param string             $failure_category Sanitized failure category.
	 * @param string             $error_code       Stable error code.
	 * @param int|null           $evidence_id      Optional evidence ID.
	 * @param ProfileRecord|null $profile          Optional profile record.
	 * @return self
	 */
	public static function failed(
		string $milestone,
		string $failure_category,
		string $error_code,
		?int $evidence_id = null,
		?ProfileRecord $profile = null
	): self {
		return new self(
			false,
			$milestone,
			$evidence_id,
			$profile,
			$failure_category,
			$error_code,
			false
		);
	}

	/**
	 * Redact sensitive fields in debug output.
	 *
	 * @return array<string, mixed>
	 */
	public function __debugInfo(): array {
		return array(
			'success'                  => $this->success,
			'milestone'                => $this->milestone,
			'evidence_id'              => $this->evidence_id,
			'failure_category'         => $this->failure_category,
			'error_code'               => $this->error_code,
			'reused_existing_evidence' => $this->reused_existing_evidence,
		);
	}
}
