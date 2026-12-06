# Phase P02-D: Secure Verification Workflow Orchestration

**Status:** Completed (`feat/p02-verification-domain`)  
**Scope:** Internal verification workflow orchestration (`VerificationWorkflowService`, `VerificationWorkflowResult`) and SSRF DNS-pinning hardening in `SecureHttpClient`.

---

## 1. Contract Reconciliation

1. **Provider Interfaces:**
   - Canonical interfaces are `WPIG\Contracts\ShahkarProviderInterface` and `WPIG\Contracts\OtpDeliveryProviderInterface` in `src/Contracts/`.
   - No `WPIG\Providers\Contracts\*` namespace exists; the P02-C report reference to `WPIG\Providers\Contracts\*` was a documentation typo.
2. **Identity Binding Authority:**
   - No separate `IdentityBindingAuthorizer` class exists.
   - Authoritative evidence-backed binding is orchestrated through:
     - `WPIG\Verification\VerificationEvidenceRepository`
     - `WPIG\Security\VerificationAuthorityGrant::issue_from_verified_evidence()`
     - `WPIG\Storage\ProfileAccessBoundary::bind_verified_identity_with_evidence()`

---

## 2. Architecture & Trust Boundaries

`VerificationWorkflowService` coordinates:
1. `AuthenticationContext` & `AuthorizationService` (derives actor `wp_user_id` and `blog_id`; never trusts caller-supplied IDs or versions).
2. `ConsentRepository` (verifies active, purpose-appropriate consent before any PII leaves the server and again before final binding).
3. `OtpChallengeService` (establishes mobile possession `mobile_verified_at` only; never establishes national-code ownership).
4. `VerificationEvidenceRepository` + `ProviderRegistry` (persists `PENDING` Shahkar attempt before HTTP, executes Shahkar outside any DB transaction, re-validates consent and profile versions after HTTP, and persists `VERIFIED` or `FAILED` evidence).
5. `VerificationAuthorityGrant` + `ProfileAccessBoundary` (issues a single-use, evidence-sealed grant and atomically binds the profile via `bind_verified_identity_with_evidence()`, enforcing D14 permanent uniqueness of `BOUND` national codes).

```mermaid
sequenceDiagram
    participant Caller as Authenticated Caller
    participant WF as VerificationWorkflowService
    participant DB as Repositories (MariaDB)
    participant Prov as ShahkarProviderInterface

    Caller->>WF: execute_shahkar_verification(national_code, mobile)
    WF->>DB: Verify Consent + Profile (mobile_verified_at != null)
    WF->>DB: Check fresh VERIFIED evidence (idempotency) & inflight guard
    WF->>DB: create_pending_attempt() [committed]
    WF->>Prov: match_mobile_and_national_code() [NO DB TRANSACTION]
    Prov-->>WF: ShahkarMatchResult (MATCH / NO_MATCH / INDETERMINATE)
    WF->>DB: Re-verify Consent + Profile versions unchanged
    WF->>DB: complete_shahkar_attempt(VERIFIED / FAILED)
    Caller->>WF: bind_verified_identity(evidence_id)
    WF->>DB: issue_from_verified_evidence() -> bind_verified_identity_with_evidence()
```

---

## 3. Workflow Milestones & State Transitions

Logical milestones (`VerificationWorkflowResult`):
- `UNVERIFIED` -> `MOBILE_VERIFIED` -> `SHAHKAR_PENDING` -> `SHAHKAR_VERIFIED` -> `IDENTITY_BOUND`

Invalid transitions (e.g., Shahkar before mobile OTP verification, binding without fresh `VERIFIED` Shahkar evidence, or re-binding an already `BOUND` profile) fail closed.

---

## 4. Idempotency, Concurrency & Error Recovery

- **Idempotency:** If fresh `VERIFIED` Shahkar evidence already exists for `(blog_id, wp_user_id, identity_version, mobile_version, national_code_hmac)`, `execute_shahkar_verification()` returns it without making a duplicate external HTTP call.
- **In-Flight Guard:** `has_inflight_attempt()` rejects concurrent Shahkar inquiries while a `PENDING` attempt is active.
- **Post-HTTP Stale State Guard:** If profile versions, mobile verification, or consent changed while the provider HTTP call was in flight, the `PENDING` attempt is marked `FAILED` (`POLICY_REJECTED`) and binding is refused.
- **No HTTP in DB Transactions:** `SecureHttpClient` and `VerificationWorkflowService` both refuse outbound HTTP if `DatabaseTransactionManager::is_in_transaction()` is true.

---

## 5. SSRF & DNS Rebinding Hardening (`SecureHttpClient`)

- `SecureHttpClient` enforces `reject_unsafe_urls => true`, strict `https://` allowlisted `(host, path)` pairs, and pre-flight public-IP validation.
- In addition, `SecureHttpClient::dispatch_with_pinned_dns()` pins the validated public IP(s) for `host:443` via `CURLOPT_RESOLVE` on `http_api_curl` for the duration of `wp_remote_post()`, preventing DNS rebinding between pre-flight DNS resolution and cURL connection.

---

## 6. Internationalization Considerations

- Generic mobile OTP possession (`OtpChallengeService`) is decoupled from country-specific identity matching (`ShahkarProviderInterface`).
- `VerificationWorkflowService` isolates Shahkar-specific matching in `execute_shahkar_verification()`, allowing future country packs to plug in alternative `IdentityMatchProviderInterface` implementations without altering `OtpChallengeService` or `ProfileAccessBoundary`.
