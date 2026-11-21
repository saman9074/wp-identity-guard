# Phase P02-A — Verification Domain, Evidence Model & Provider Contracts

**Project:** WP Identity Guard Free  
**Version Baseline:** `v0.1.0-alpha.1`  
**Phase:** `P02-A`  
**Schema Version:** `1.0.0` (100% compatible with P01 `SchemaDefinition`)

---

## 1. Overview & Architectural Scope

Phase P02-A establishes the verification domain model, deterministic state machine, persisted evidence repository (`{$wpdb->prefix}wpig_verifications`), OTP challenge domain policy, replaceable provider contracts, and authoritative identity-binding verification (`P01-REV-001` closure) for WP Identity Guard.

To preserve strict separation of concerns and fail-closed security boundaries, Phase P02 is split into explicit sub-phases:

- **P02-A (This Phase):** Verification domain primitives (`WPIG\Verification\*`), provider contracts (`WPIG\Contracts\*`), `wpig_verifications` persistence (`VerificationEvidenceRepository`), OTP domain policy (`OtpChallengePolicy`), and authoritative evidence enforcement in `VerificationAuthorityGrant` and `ProfileAccessBoundary`.
- **P02-B (Next Phase):** Concrete `wpig_otp_challenges` persistence repository, OTP challenge issuance/verification orchestration, rate-limiting enforcement, and audit emission.
- **P02-C (Future Phase):** Concrete HTTP provider adapters (API.ir, Zohal, SMS gateway drivers), SSRF/TLS egress controls, and timeout/circuit-breaker handling.
- **P02-D (Future Phase):** WordPress REST/AJAX endpoints, user verification workflow UI, and WooCommerce/checkout guards.

---

## 2. Domain Architecture

### 2.1 Components

| Component | Namespace | Responsibility |
| --- | --- | --- |
| `VerificationOperation` | `WPIG\Verification` | Canonical operation codes (`otp_send`, `otp_verify`, `shahkar`, `card_match`) and `subject_hmac` requirements. |
| `VerificationFailureCategory` | `WPIG\Verification` | Normalized, non-sensitive failure taxonomy (14 categories), retryability policy, and target state mapping. |
| `VerificationStateMachine` | `WPIG\Verification` | Canonical states (`UNVERIFIED`, `PENDING`, `VERIFIED`, `REJECTED`, `UNAVAILABLE`, `INVALID_INPUT`, `EXPIRED`, `REVIEW_REQUIRED`), allowed state transitions, and authority checks. |
| `OtpDeliveryRequest` | `WPIG\Verification` | Redacted request value object (`SensitiveValue` wraps E.164 mobile and plaintext OTP code; serialization blocked). |
| `OtpDeliveryResult` | `WPIG\Verification` | Normalized result of an SMS OTP dispatch attempt. Always returns `can_authorize_identity_binding() === false`. |
| `ShahkarMatchRequest` | `WPIG\Verification` | Redacted request value object (`SensitiveValue` wraps raw 10-digit national code and E.164 mobile; tracks `subject_hmac`, `identity_version`, `mobile_version`). |
| `ShahkarMatchResult` | `WPIG\Verification` | Normalized result of a Shahkar ownership inquiry (`MATCHED`, `MISMATCHED`, `INDETERMINATE`). Fails closed on ambiguous HTTP 200 responses or unsafe provider references. |
| `VerificationEvidenceRecord` | `WPIG\Verification` | Immutable domain record representing a row in `{$wpdb->prefix}wpig_verifications` with authoritative Shahkar binding validation. |
| `VerificationEvidenceRepository` | `WPIG\Verification` | Persistence repository for `{$wpdb->prefix}wpig_verifications` with idempotency, in-flight lock detection, `SELECT ... FOR UPDATE`, and version superseding. |
| `OtpChallengePolicy` | `WPIG\Verification` | Pure domain policy for CSPRNG numeric OTP generation, `wpig:v1:otp_challenge` keyed HMAC verification, one-time challenge state transitions, and resend/hourly rate limits. |
| `OtpDeliveryProviderInterface` | `WPIG\Contracts` | Contract for pluggable SMS OTP delivery providers. |
| `ShahkarProviderInterface` | `WPIG\Contracts` | Contract for pluggable Shahkar (`mobile ↔ national_code`) verification providers. |

---

## 3. Verification State Machine

`VerificationStateMachine` reconciles the profile verification lifecycle (`wpig_profiles.verification_state`) with individual verification evidence rows (`wpig_verifications.state`).

### 3.1 Canonical States

| State | Terminal for Evidence Attempt? | Authorizes Identity Binding? | Meaning |
| --- | --- | --- | --- |
| `UNVERIFIED` | No | No | Initial profile state before any verification attempt starts. |
| `PENDING` | No | **No** | Verification attempt created and in flight; awaiting completion. |
| `VERIFIED` | **Yes** | **Only when `operation === 'shahkar'`** | Authoritative positive match confirmed by provider. |
| `REJECTED` | **Yes** | No | Definitive negative outcome (e.g., Shahkar mismatch, invalid OTP, max attempts, conflict). |
| `UNAVAILABLE` | **Yes** | No | Indeterminate outcome due to provider timeout, outage, auth/quota error, or malformed response. |
| `INVALID_INPUT` | **Yes** | No | Input failed local canonical validation or provider input format rejection. |
| `EXPIRED` | **Yes** | No | Verification window expired or attempt was superseded by an identity/mobile version bump. |
| `REVIEW_REQUIRED` | No | No | Manual administrative review required (profile-level hold). |

### 3.2 State Transition Diagram

```mermaid
stateDiagram-v2
    [*] --> UNVERIFIED
    UNVERIFIED --> PENDING : create_pending_attempt()
    UNVERIFIED --> INVALID_INPUT : local validation failure

    PENDING --> VERIFIED : explicit provider positive match
    PENDING --> REJECTED : mismatch / conflict / invalid OTP
    PENDING --> UNAVAILABLE : timeout / 5xx / malformed response
    PENDING --> INVALID_INPUT : provider input rejection
    PENDING --> EXPIRED : TTL elapsed / version superseded
    PENDING --> REVIEW_REQUIRED : policy escalation

    VERIFIED --> EXPIRED : retention expiry / re-verification
    VERIFIED --> UNVERIFIED : profile identity or mobile rotation
```

> [!IMPORTANT]
> Terminal evidence states (`VERIFIED`, `REJECTED`, `UNAVAILABLE`, `INVALID_INPUT`, `EXPIRED`) **never** transition back to `PENDING` or `VERIFIED` on the same `wpig_verifications` row. A new verification attempt requires a fresh `idempotency_key` and a new evidence row.

---

## 4. Failure Taxonomy (`VerificationFailureCategory`)

All provider and domain errors are mapped to normalized, non-sensitive codes suitable for `wpig_verifications.safe_error_code` and `wpig_audit_logs`:

| Category Constant | `safe_error_code` | Retryable? | Target Evidence State |
| --- | --- | --- | --- |
| `IDENTITY_MISMATCH` | `IDENTITY_MISMATCH` | No | `REJECTED` |
| `INVALID_INPUT` | `INVALID_INPUT` | No | `INVALID_INPUT` |
| `OTP_INVALID_CODE` | `OTP_INVALID_CODE` | No | `REJECTED` |
| `OTP_EXPIRED` | `OTP_EXPIRED` | Yes (new challenge) | `EXPIRED` |
| `OTP_MAX_ATTEMPTS_EXCEEDED` | `OTP_MAX_ATTEMPTS_EXCEEDED` | No | `REJECTED` |
| `RATE_LIMITED` | `RATE_LIMITED` | Yes (after backoff) | `UNAVAILABLE` |
| `PROVIDER_TIMEOUT` | `PROVIDER_TIMEOUT` | Yes | `UNAVAILABLE` |
| `PROVIDER_UNAVAILABLE` | `PROVIDER_UNAVAILABLE` | Yes | `UNAVAILABLE` |
| `PROVIDER_AUTH_FAILED` | `PROVIDER_AUTH_FAILED` | No | `UNAVAILABLE` |
| `PROVIDER_QUOTA_EXCEEDED` | `PROVIDER_QUOTA_EXCEEDED` | No | `UNAVAILABLE` |
| `PROVIDER_MALFORMED_RESPONSE` | `PROVIDER_MALFORMED_RESPONSE` | No | `UNAVAILABLE` |
| `CONSENT_MISSING` | `CONSENT_MISSING` | No | `REJECTED` |
| `IDENTITY_CONFLICT` | `IDENTITY_CONFLICT` | No | `REJECTED` |
| `VERSION_SUPERSEDED` | `VERSION_SUPERSEDED` | Yes (with new version) | `EXPIRED` |

---

## 5. Provider Contracts & Redaction Boundaries

### 5.1 `OtpDeliveryProviderInterface` & `ShahkarProviderInterface`

- `OtpDeliveryProviderInterface::send_otp(OtpDeliveryRequest $request): OtpDeliveryResult`
- `ShahkarProviderInterface::verify_ownership(ShahkarMatchRequest $request): ShahkarMatchResult`
- Both contracts require `get_provider_slug(): string` matching `^[a-z0-9][a-z0-9_-]{1,31}$` and `is_configured(): bool`.
- Adapters **must never** throw unhandled exceptions containing raw HTTP payloads, credentials, national codes, mobile numbers, or OTP codes; all failures return a normalized result object.

### 5.2 Fail-Closed Shahkar Response Normalization

`ShahkarMatchResult::from_normalized_provider_response()` enforces:
1. Only strict boolean `$is_matched === true` produces `OUTCOME_MATCHED` (`VERIFIED`).
2. Strict boolean `$is_matched === false` produces `OUTCOME_MISMATCHED` (`REJECTED`, `IDENTITY_MISMATCH`).
3. `$is_matched === null` (e.g., HTTP 200 with missing/non-boolean match flag or empty JSON) fails closed to `OUTCOME_INDETERMINATE` (`UNAVAILABLE`, `PROVIDER_MALFORMED_RESPONSE`).
4. Any `provider_reference` that violates opaque reference formatting (`^[A-Za-z0-9._:-]{1,128}$`) or embeds a raw 10-digit national code or Iranian mobile pattern (`09\d{9}` / `+989\d{9}`) is rejected and fails closed to `OUTCOME_INDETERMINATE` (`PROVIDER_MALFORMED_RESPONSE`).

---

## 6. Two-Phase Transaction & Trust-Boundary Pattern

To prevent database connection exhaustion and lock contention during external provider calls, verification execution follows a strict two-phase transaction pattern:

```mermaid
sequenceDiagram
    participant Caller as Verification Service
    participant DB as MariaDB (wpig_verifications / wpig_profiles)
    participant Provider as External Provider (Shahkar / SMS)

    Note over Caller,DB: Phase A — Short DB Transaction
    Caller->>DB: Check active consent & in-flight lock
    Caller->>DB: INSERT wpig_verifications (state = PENDING, identity_version, mobile_version)
    DB-->>Caller: Pending VerificationEvidenceRecord (id)

    Note over Caller,Provider: External I/O (NO Database Transaction Held)
    Caller->>Provider: verify_ownership(ShahkarMatchRequest)
    Provider-->>Caller: ShahkarMatchResult (MATCHED / MISMATCHED / INDETERMINATE)

    Note over Caller,DB: Phase B — Short DB Transaction (SELECT ... FOR UPDATE)
    Caller->>DB: Lock wpig_verifications row & check current profile versions
    alt Profile identity_version or mobile_version changed mid-flight
        Caller->>DB: UPDATE wpig_verifications SET state = EXPIRED, safe_error_code = VERSION_SUPERSEDED
    else Versions match & result is MATCHED
        Caller->>DB: UPDATE wpig_verifications SET state = VERIFIED, completed_at = now
        Caller->>Caller: VerificationAuthorityGrant::issue_from_verified_evidence()
        Caller->>DB: ProfileAccessBoundary::bind_verified_identity_with_evidence()
    else Result is MISMATCHED or INDETERMINATE
        Caller->>DB: UPDATE wpig_verifications SET state = REJECTED/UNAVAILABLE, safe_error_code = ...
    end
```

---

## 7. Closing `P01-REV-001` — Authoritative Identity Binding Contract

In P01, `VerificationAuthorityGrant::issue()` validated HMAC integrity and version bindings on the in-memory token, while `P01-REV-001` deferred persisted evidence cross-checking to P02.

Phase P02-A closes `P01-REV-001` at **both** grant issuance and the persistence boundary:

1. **Evidence-Backed Grant Issuance (`VerificationAuthorityGrant::issue_from_verified_evidence()`):**
   - Requires a persisted `VerificationEvidenceRecord` (`id >= 1`).
   - Verifies via `VerificationEvidenceRecord::is_valid_authoritative_shahkar_evidence_for()` that:
     - `operation === 'shahkar'` (an `otp_send` or `otp_verify` row can never issue an authority grant)
     - `state === 'VERIFIED'`
     - `safe_error_code === null`
     - `completed_at !== null` and not expired at `$now_utc`
     - `blog_id`, `wp_user_id`, `identity_version`, and `mobile_version` match the target profile
     - `subject_hmac` matches the profile's 64-hex `national_code_hmac` in constant time (`hash_equals`)
   - Seals `verification_evidence_id` directly into the HMAC-SHA-256 signature payload (`wpig:v1:verification_authority_grant`).
2. **Persistence Boundary Verification (`ProfileAccessBoundary::bind_verified_identity_with_evidence()`):**
   - Before invoking `ProfileRepository::bind_verified_identity()`, `ProfileAccessBoundary` loads the persisted `wpig_verifications` row by `$authority_grant->verification_evidence_id` from `VerificationEvidenceRepository`.
   - Re-verifies the persisted database row against the live profile's `(blog_id, wp_user_id, identity_version, mobile_version, national_code_hmac)` and confirms `mobile_verified_at !== null` and active consent (`ConsentRepository::PURPOSE_IDENTITY_VERIFICATION`).
   - Within `ProfileRepository::bind_verified_identity()`, the profile row is locked with `SELECT ... FOR UPDATE`, preventing TOCTOU races if `rotate_national_code()` or `rotate_mobile()` occurred concurrently.

### 7.1 All 9 Identity-Binding Preconditions

| # | Precondition | Enforced By |
| --- | --- | --- |
| 1 | Authenticated actor principal (`AuthorizationService::authorize_profile_write()`) | `ProfileAccessBoundary` |
| 2 | Explicit active user consent (`PURPOSE_IDENTITY_VERIFICATION`, current policy version) | `ProfileAccessBoundary` (`ConsentRepository`) |
| 3 | Validated canonical 10-digit Iranian national code & E.164 `+989...` mobile | `ShahkarMatchRequest` / `NationalCodeValidator` / `MobileNormalizer` |
| 4 | Mobile ownership verified via OTP (`profile.mobile_verified_at !== null`) | `ProfileAccessBoundary` & `ProfileRepository` |
| 5 | Persisted `wpig_verifications` row with `operation = 'shahkar'` and `state = 'VERIFIED'` | `VerificationAuthorityGrant::issue_from_verified_evidence()` & `ProfileAccessBoundary` |
| 6 | Evidence `subject_hmac` matches profile `national_code_hmac` in constant time | `VerificationEvidenceRecord::is_valid_authoritative_shahkar_evidence_for()` |
| 7 | Evidence & grant `(identity_version, mobile_version)` match the locked profile row | `ProfileAccessBoundary` & `ProfileRepository` (`SELECT ... FOR UPDATE`) |
| 8 | Cross-account duplicate check passes (`uq_wpig_profiles_blog_nc_verified`) | `ProfileRepository::bind_verified_identity()` |
| 9 | Structured non-PII audit event emitted (`identity.bound` / `access.denied`) | `ProfileAccessBoundary` (`AuditService`) |

---

## 8. OTP Challenge Domain Policy (Readiness for P02-B)

`OtpChallengePolicy` defines the pure domain invariants that P02-B's `wpig_otp_challenges` repository and OTP service will execute:

- **CSPRNG Code Generation:** `random_int()` zero-padded numeric codes (`MIN_DIGITS = 4`, `MAX_DIGITS = 8`, default `6`).
- **Keyed HMAC Challenge Digest:** Delegates to `IdentityFingerprinter::fingerprint_otp_challenge()` (`wpig:v1:otp_challenge` domain separator + `challenge_id` + `mobile_hmac` + `otp_code`). Plaintext OTP codes are never stored.
- **One-Time Consumption & Attempt Lockout:**
  - Only `PENDING` challenges before `expires_at` with `attempt_count < max_attempts` may be evaluated.
  - Correct code transitions `PENDING -> CONSUMED` (`consumed_at = now`). Replaying the same code against a `CONSUMED` challenge is rejected (`OTP_EXPIRED`).
  - Incorrect code increments `attempt_count`; reaching `max_attempts` transitions `PENDING -> LOCKED` (`OTP_MAX_ATTEMPTS_EXCEEDED`).
- **Rate Limits:** Default `60s` resend cooldown (`DEFAULT_RESEND_COOLDOWN_SECONDS`) and `5` challenges/hour (`DEFAULT_MAX_SENDS_PER_HOUR`).

---

## 9. Remaining Decisions & Phase P02-B / P02-C Prerequisites

| Decision ID | Topic | Status for P02-A | Impact on Future Phases |
| --- | --- | --- | --- |
| `D04` | Primary SMS OTP & Shahkar provider selection (API.ir vs Zohal vs SMS gateways) | Abstracted behind `OtpDeliveryProviderInterface` & `ShahkarProviderInterface` | Required before P02-C concrete HTTP adapters. |
| `D05` / `DS-5` | Shahkar birth-date requirement by specific provider endpoints | `ShahkarMatchRequest` models `national_code` + `mobile` without persisting `birth_date` (per P01 `D01` transient-only decision) | If a P02-C provider requires transient `birth_date`, it can be passed as an optional transient `SensitiveValue` without schema changes. |
| `D06` | WooCommerce checkout enforcement policy | Out of scope for P02-A | Addressed in P02-D. |
| `D11` | Verification evidence retention TTL | Supported via `VerificationEvidenceRecord::$expires_at` and `idx_wpig_verifications_state_exp` | Retention cleanup cron scheduled in later phase. |
