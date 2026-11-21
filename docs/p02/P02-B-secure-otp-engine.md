# Phase P02-B — Secure OTP Challenge Repository & Service

**Project:** WP Identity Guard Free  
**Version Baseline:** `v0.1.0-alpha.1` / `P02-A` (`02ba04eea5753e57939284c4504728f56378c932`)  
**Phase:** `P02-B`  
**Schema Version:** `1.0.0` (100% compatible with P01 `SchemaDefinition`)

---

## 1. Overview & Architectural Scope

Phase P02-B implements the production-oriented SMS OTP challenge repository (`OtpChallengeRepository`), immutable metadata record (`OtpChallengeRecord`), orchestration service (`OtpChallengeService`), and authorized mobile-verification persistence (`ProfileAccessBoundary::record_own_mobile_verified()`), plus a mandatory security preflight closing any legacy evidence-free binding path (`P01-REV-001`).

### 1.1 Mandatory Security Preflight (`P01-REV-001` Closure)

Before implementing OTP, all production identity-binding paths were audited:

- `ProfileAccessBoundary::$evidence_repository` is now a **required, non-nullable** internal dependency (automatically instantiated over `$repository->get_wpdb()` if not explicitly injected). Callers cannot bypass evidence checks by omitting an optional dependency.
- `ProfileAccessBoundary::bind_verified_identity()` now **unconditionally** requires `$authority_grant->verification_evidence_id >= 1`. Evidence-free legacy grants (`VerificationAuthorityGrant::issue()` with `$verification_evidence_id === null`) are rejected on **every** boundary binding path (`bind_verified_identity()` and `bind_verified_identity_with_evidence()`).
- Persisted Shahkar evidence verification (`assert_persisted_shahkar_evidence_for_binding()`) is re-evaluated **inside** `ProfileRepository::run_in_transaction()` immediately before `ProfileRepository::bind_verified_identity()`, eliminating check-then-use (TOCTOU) race windows at the database mutation boundary.

---

## 2. OTP Lifecycle & Two-Phase Transaction Boundary

To prevent database connection exhaustion, row-lock contention, and stale asynchronous state activation during external SMS gateway calls, `OtpChallengeService` enforces a strict two-phase transaction boundary:

```mermaid
sequenceDiagram
    participant Caller as Authenticated User
    participant Service as OtpChallengeService
    participant Boundary as ProfileAccessBoundary
    participant Repo as OtpChallengeRepository (wpig_otp_challenges)
    participant EvRepo as VerificationEvidenceRepository (wpig_verifications)
    participant Provider as OtpDeliveryProviderInterface

    Caller->>Service: request_challenge(actor_id, target_id, mobile_version, consent, ip)
    Service->>Boundary: get_masked_profile() & decrypt_identity(PURPOSE_VERIFICATION_DISPATCH)
    Boundary-->>Service: ProfileRecord & DecryptedIdentityData (SensitiveValue mobile)
    Service->>Service: OtpChallengePolicy::generate_code() (CSPRNG SensitiveValue)

    Note over Service,Repo: Phase A — Short DB Transaction + MariaDB Advisory Locks
    Service->>Repo: GET_LOCK(user) & GET_LOCK(ip_hmac) + START TRANSACTION
    Repo->>Repo: Lock user PENDING challenges (FOR UPDATE) & check cooldown/hourly limits
    alt Rate Limit or Cooldown Exceeded
        Repo-->>Service: rate_limited = true (COMMIT & RELEASE_LOCK)
        Service-->>Caller: status = RATE_LIMITED (Provider NEVER called)
    else Within Rate Limits
        Repo->>Repo: Mark prior PENDING challenges EXPIRED or SUPERSEDED
        Repo->>Repo: INSERT PENDING row & bind purpose-separated code_hmac to AUTO_INCREMENT id
        Repo-->>Service: OtpChallengeRecord (COMMIT & RELEASE_LOCK)
        Service->>EvRepo: create_pending_attempt(operation = 'otp_send')
    end

    Note over Service,Provider: External I/O (NO Database Transaction or Lock Held)
    Service->>Provider: deliver_otp(OtpDeliveryRequest)
    Provider-->>Service: OtpDeliveryResult (DELIVERED or FAILED)
    Service->>Service: Wipe plaintext OTP & mobile SensitiveValue buffers in finally

    Note over Service,EvRepo: Phase B — Short DB Transaction
    alt Profile mobile_version rotated mid-flight OR challenge no longer PENDING
        Service->>Repo: supersede_challenge_if_pending() -> SUPERSEDED
        Service->>EvRepo: transition_attempt_state(otp_send -> EXPIRED / VERSION_SUPERSEDED)
    else Delivery FAILED
        Service->>Repo: supersede_challenge_if_pending() -> SUPERSEDED
        Service->>EvRepo: transition_attempt_state(otp_send -> UNAVAILABLE/REJECTED)
    else Delivery DELIVERED
        Service->>EvRepo: transition_attempt_state(otp_send -> VERIFIED)
        Service-->>Caller: status = PENDING (awaiting user code submission)
    end
```

---

## 3. OTP Challenge State Transitions

`wpig_otp_challenges.state` is governed by `OtpChallengePolicy`:

```mermaid
stateDiagram-v2
    [*] --> PENDING : create_challenge_with_rate_limit()
    PENDING --> CONSUMED : constant-time HMAC match (one-time use)
    PENDING --> LOCKED : attempts >= max_attempts
    PENDING --> EXPIRED : expires_at <= now_utc
    PENDING --> SUPERSEDED : new challenge issued / mobile_version rotated / delivery failed
```

| State | Terminal? | Description |
| --- | --- | --- |
| `PENDING` | No | Active challenge awaiting user OTP submission before `expires_at` with `attempts < max_attempts`. |
| `CONSUMED` | **Yes** | Verified and consumed once (`consumed_at` populated). Cannot be reused or re-verified. |
| `LOCKED` | **Yes** | Permanently locked after `attempts` reached `max_attempts`. Subsequent submissions (even with the correct code) are rejected. |
| `EXPIRED` | **Yes** | Challenge TTL elapsed (`expires_at <= now_utc`). |
| `SUPERSEDED` | **Yes** | Invalidated by a newer challenge request, a profile `mobile_version` change, or an SMS delivery failure. |

---

## 4. Repository & Service Interfaces

### 4.1 `OtpChallengeRecord` (`src/Verification/OtpChallengeRecord.php`)
Immutable value object exposing safe challenge metadata (`id`, `blog_id`, `wp_user_id`, `mobile_version`, `hmac_key_id`, `state`, `attempts`, `max_attempts`, `has_requester_ip_hmac`, `expires_at`, `consumed_at`, `created_at`).
- **Redaction Guarantee:** Never stores or exposes `code_hmac`, `mobile_hmac`, `requester_ip_hmac`, or plaintext OTP codes.

### 4.2 `OtpChallengeRepository` (`src/Verification/OtpChallengeRepository.php`)
- `create_challenge_with_rate_limit(...)`: Acquires MariaDB session advisory locks (`GET_LOCK`), evaluates cooldown and hourly rate limits, supersedes/expires prior `PENDING` rows, inserts a new `PENDING` row, and binds `code_hmac` (`wpig:v1:otp_challenge|<id>|<wp_user_id>|<code>`) to the new `AUTO_INCREMENT` primary key inside one transaction.
- `find_by_id(int $challenge_id): ?OtpChallengeRecord`
- `find_eligible_active_challenge(int $wp_user_id, int $mobile_version, string $mobile_hmac, ?string $now_utc = null): ?OtpChallengeRecord`
- `verify_and_consume_or_record_failure(...)`: Locks the challenge row (`SELECT ... FOR UPDATE`), enforces user and `mobile_version` binding, checks expiration and attempt limits, performs constant-time HMAC verification, and atomically transitions to `CONSUMED` or increments `attempts` (transitioning to `LOCKED` at `max_attempts`).
- `supersede_challenge_if_pending(int $challenge_id, int $expected_wp_user_id): ?OtpChallengeRecord`
- `supersede_pending_for_user(int $wp_user_id, ?int $current_mobile_version = null): int`
- `expire_overdue_challenges(?string $now_utc = null, int $batch_size = 100): int`
- `cleanup_terminal_challenges(string $cutoff_utc, int $batch_size = 100): int`

### 4.3 `OtpChallengeService` (`src/Verification/OtpChallengeService.php`)
- `request_challenge(...)`: Authorizes actor and consent via `ProfileAccessBoundary`, generates CSPRNG OTP, executes Phase A persistence + rate limiting, invokes `OtpDeliveryProviderInterface::deliver_otp()` outside DB transactions, wipes all `SensitiveValue` buffers in `finally`, and executes Phase B delivery outcome handling.
- `verify_challenge(...)`: Authorizes actor and active consent, and executes `OtpChallengeRepository::verify_and_consume_or_record_failure()` + `ProfileAccessBoundary::record_own_mobile_verified()` inside a **single database transaction** so challenge consumption and `wpig_profiles.mobile_verified_at` persistence are atomic.

---

## 5. Rate-Limit & Concurrency Implementation

### 5.1 Atomic Cross-Worker Rate Limiting Without New Tables
- Uses the existing P01 `wpig_otp_challenges` table and indexes:
  - `idx_wpig_otp_user_state (wp_user_id, mobile_version, state, expires_at)`
  - `idx_wpig_otp_mobile_rate (mobile_hmac, created_at)`
  - `idx_wpig_otp_ip_rate (requester_ip_hmac, created_at)`
- To prevent concurrent requests across separate PHP-FPM workers from racing past rate-limit SELECT queries before INSERT commits, `OtpChallengeRepository::create_challenge_with_rate_limit()` acquires deterministic MariaDB session advisory locks (`SELECT GET_LOCK(?, 5)`):
  - Per-user lock: `wpig_otp_u_<blog_id>_<wp_user_id>`
  - Per-IP lock (when IP is supplied): `wpig_otp_ip_<blog_id>_<substr(requester_ip_hmac, 0, 32)>`
- Locks are acquired in sorted lexicographical order (preventing deadlocks) and released in reverse order in a `finally` block immediately after the short transaction commits.
- IP addresses (IPv4 and IPv6) are canonicalized via `inet_pton()` + `inet_ntop()` before computing `wpig:v1:ip_rate` keyed HMAC-SHA-256 digests (`requester_ip_hmac`), ensuring expanded and compressed IPv6 representations share the exact same rate-limit bucket without storing raw IP addresses.

### 5.2 Concurrency Behavior on Verification
- `verify_and_consume_or_record_failure()` executes `SELECT * FROM wpig_otp_challenges WHERE id = %d LIMIT 1 FOR UPDATE` inside an InnoDB transaction.
- Concurrent verification attempts on the same challenge ID across independent database connections are serialized by InnoDB's row lock: the first connection consumes the challenge (`state = 'CONSUMED'`, `consumed_at = now`) or increments `attempts`, and the second connection observes the committed terminal/updated state upon acquiring the row lock.
- Because `ProfileAccessBoundary::record_own_mobile_verified()` executes inside the same transaction, any failure during profile update (such as a concurrent `mobile_version` change or consent withdrawal) rolls back the `CONSUMED` state automatically.

---

## 6. Error Taxonomy & Audit Behavior

| Scenario | Service `outcome` / `status` | `safe_error_code` | Audit Event & Outcome |
| --- | --- | --- | --- |
| Challenge created & SMS delivered | `PENDING` | `NONE` | `identity.verification_attempted` (`SUCCESS`, `operation = otp_send`) |
| Resend cooldown or hourly limit exceeded | `RATE_LIMITED` | `RATE_LIMITED` | `identity.verification_attempted` (`RATE_LIMITED`, `operation = otp_send`) |
| SMS provider delivery failure / timeout | `FAILED` | `PROVIDER_UNAVAILABLE` / `PROVIDER_TIMEOUT` | `identity.verification_attempted` (`UNAVAILABLE` / `FAILURE`, `operation = otp_send`) |
| Prior pending challenge superseded | `SUPERSEDED` | `VERSION_SUPERSEDED` | `identity.verification_attempted` (`FAILURE`, `operation = otp_send`) |
| Valid OTP code verified | `VERIFIED` | `NONE` | `identity.verification_attempted` (`SUCCESS`, `operation = otp_verify`) |
| Wrong OTP code (`attempts < max_attempts`) | `INVALID_CODE` | `OTP_INVALID_CODE` | `identity.verification_attempted` (`FAILURE`, `operation = otp_verify`) |
| Max failed attempts reached (`LOCKED`) | `LOCKED` / `ALREADY_LOCKED` | `OTP_MAX_ATTEMPTS_EXCEEDED` | `identity.verification_attempted` (`FAILURE`, `operation = otp_verify`) |
| Expired or already-consumed challenge | `EXPIRED` / `ALREADY_CONSUMED` | `OTP_EXPIRED` | `identity.verification_attempted` (`FAILURE`, `operation = otp_verify`) |
| Profile `mobile_version` changed | `VERSION_SUPERSEDED` | `VERSION_SUPERSEDED` | `identity.verification_attempted` (`FAILURE`, `operation = otp_verify`) |
| Cross-user IDOR attempt | Throws `AuthorizationException` | `CROSS_USER_FORBIDDEN` | `authorization.denied` (`DENIED`) |

---

## 7. Cryptographic & PHP Memory-Clearing Assumptions

1. **Purpose-Separated Keyed HMAC (`wpig:v1:otp_challenge`):**
   - Computed over `<challenge_id>|<wp_user_id>|<otp_code_ascii>` using the active 256-bit HMAC key (`WPIG_HMAC_KEY`) managed by `KeyProviderInterface`.
   - Never uses plain SHA-256, MD5, or WordPress salts.
   - Fails closed with `CryptoException::CODE_KEY_MISSING` if `WPIG_HMAC_KEY` is missing or invalid.
2. **PHP Memory-Clearing Limitations:**
   - Plaintext OTP codes and decrypted mobile numbers are wrapped in `SensitiveValue` and wiped via `sodium_memzero()` in `finally` blocks immediately after `OtpDeliveryProviderInterface::deliver_otp()` and `OtpChallengeService::verify_challenge()`.
   - **Accurate Limitation Note:** While `sodium_memzero()` overwrites the underlying Zend `zend_string` buffer in place when refcount allows, PHP's copy-on-write string interning, temporary stack copies during function calls, or userland provider driver string concatenation may leave transient copies in process memory until the PHP request terminates. Wiping via `SensitiveValue::wipe()` minimizes the exposure window within the PHP worker and prevents leakage via `var_dump()`, stack traces, serialization, or post-dispatch heap inspection.

---

## 8. Verification Scope Boundary & Remaining Blockers for P02-C

- **What OTP Verification Establishes:** Proves possession of the profile's current `mobile_version` and records `wpig_profiles.mobile_verified_at` + a `VERIFIED` `otp_verify` row in `wpig_verifications`.
- **What OTP Verification Does NOT Establish:** Does **not** prove national-code ownership, does **not** satisfy Shahkar verification, does **not** set `binding_state = 'BOUND'` or `identity_state = 'VERIFIED'`, and cannot issue a `VerificationAuthorityGrant`.
- **Remaining Decisions for Phase P02-C (Concrete Provider Adapters):**
  - `D04`: Legal retention window approval (destructive pruning of `wpig_audit_events` and `wpig_verifications` remains disabled by default until finalized).
  - Concrete HTTP provider adapter configuration for API.ir / Zohal / SMS gateways (to be implemented in Phase P02-C behind `OtpDeliveryProviderInterface` and `ShahkarProviderInterface`).
