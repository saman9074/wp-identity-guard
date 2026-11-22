# Phase P02-C — Provider Adapters & Secure HTTP Integration

**Project:** WP Identity Guard Free  
**Version Baseline:** `v0.1.0-alpha.1` / `P02-B` (`2e112f9a8fab10c5eac5b96fc6dde7f8053f5906`)  
**Phase:** `P02-C`  
**Schema Version:** `1.0.0` (100% compatible with P01 `SchemaDefinition`)

---

## 1. Overview & Architectural Scope

Phase P02-C implements verified, fail-closed Iranian identity and SMS OTP provider adapters (`ApiIrShahkarAdapter`, `ZohalShahkarAdapter`, `ApiIrSmsOtpAdapter`), a hardened WordPress HTTPS transport client (`SecureHttpClient`, `HttpResponse`), server-side provider credential resolution (`ProviderCredentialResolver`), configuration wiring (`ProviderRegistry`), and three Phase P02-B security regressions (`DatabaseTransactionManager` cross-repository transaction ownership, temporary OTP HMAC sentinel validation, and spoof-resistant `ClientIpResolver`).

---

## 2. Provider Capability Matrix & Contract Provenance

All adapters are derived strictly from verified OpenAPI specifications validated during Phase P00 (without copying proprietary vendor OpenAPI files or vendor placeholder data into the public repository).

| Provider | Operation | Status | HTTP Method & Verified Endpoint | Auth Header & Server Secret (`K1`/`K2`) | Request JSON Fields | Authoritative Positive Match Criteria |
| --- | --- | --- | --- | --- | --- | --- |
| **API.ir** (`api_ir`) | Shahkar (`mobile ↔ national_code`) | **IMPLEMENTED** (`ApiIrShahkarAdapter`) | `POST https://s.api.ir/api/sw1/Shahkar` (or `/api/sw1/ShahkarLite`) | `Authorization: Bearer <token>` (`WPIG_API_IR_TOKEN`) | `{"nationalCode": string, "mobile": string, "isCompany": false}` (`ShahkarLite` omits `isCompany`) | HTTP 2xx **AND** `success === true` **AND** `data === true` **AND** `code >= 0 && code < 400` with zero error fields |
| **API.ir** (`api_ir`) | SMS OTP Delivery (`otp_send`) | **IMPLEMENTED** (`ApiIrSmsOtpAdapter`) | `POST https://s.api.ir/api/sw1/SmsOTP` | `Authorization: Bearer <token>` (`WPIG_API_IR_TOKEN`) | `{"code": string, "mobile": string, "template": int (0..4, default 1)}` | HTTP 2xx **AND** `success === true` **AND** `data === true` (proves transport acceptance only; never proves mobile ownership) |
| **Zohal** (`zohal`) | Shahkar (`mobile ↔ national_code`) | **IMPLEMENTED** (`ZohalShahkarAdapter`) | `POST https://service.zohal.io/api/v0/services/inquiry/shahkar` | `Authorization: Bearer <token>` (`WPIG_ZOHAL_TOKEN`) | `{"mobile": string (11 chars), "national_code": string (10 chars)}` | HTTP 2xx **AND** `result === 1` **AND** `response_body.error_code === null` **AND** `response_body.data.matched === true` |
| **Zohal** (`zohal`) | SMS OTP Delivery (`otp_send`) | **NOT_IMPLEMENTED / BLOCKED** | None in verified Zohal specification (only `/api/v0/services/inquiry/voice_otp` exists) | N/A | N/A | N/A — `ProviderRegistry::resolve_otp_delivery_provider('zohal')` returns `null` and reports `NOT_IMPLEMENTED` |

> [!IMPORTANT]
> **Missing Provider Dependency Note:** Because Zohal's verified specification does not expose an SMS OTP endpoint, deployments using Zohal for Shahkar inquiry require either API.ir (`ApiIrSmsOtpAdapter`) or a dedicated pluggable `OtpDeliveryProviderInterface` SMS gateway adapter for mobile OTP delivery.

---

## 3. Hardened HTTP Security Model (`SecureHttpClient`)

`SecureHttpClient` wraps WordPress's official `wp_remote_post()` API with defense-in-depth transport controls:

1. **HTTPS & Hardcoded Destination Allowlist:**
   - Enforces `scheme === 'https'` on default port `443` with no userinfo, no query string, no fragments, and no path traversal (`..`, `//`, `%`, `\`).
   - Allows only exact `(host, path)` pairs in `SecureHttpClient::ALLOWED_DESTINATIONS`:
     - `s.api.ir`: `/api/sw1/Shahkar`, `/api/sw1/ShahkarLite`, `/api/sw1/SmsOTP`
     - `service.zohal.io`: `/api/v0/services/inquiry/shahkar`
   - Arbitrary or user-supplied base URLs are impossible.
2. **Pre-Flight DNS/IP SSRF Protection:**
   - Resolves target host A/AAAA records before dispatch and validates every resolved IP via ` filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)`.
   - Blocks loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata endpoints (`169.254.169.254`, `fe80::/10`), and unique-local IPv6 (`fc00::/7`).
3. **Redirects Disabled & Rejected:**
   - Passes `'redirection' => 0` and `'reject_unsafe_urls' => true` to `wp_remote_post()`.
   - Any `3xx` status code or response carrying a `Location` header is rejected fail-closed as `PROVIDER_MALFORMED_RESPONSE`.
4. **Timeouts, Size Limits & Strict JSON Validation:**
   - Enforces bounded timeouts (`1..15` seconds, default `8` seconds) and `'limit_response_size' => 65536` (`64 KiB`).
   - Requires a JSON `Content-Type` (`application/json`, `text/json`, or `application/*+json`) and decodes with `JSON_THROW_ON_ERROR` (max depth `16`), requiring a non-empty top-level JSON object.
5. **Zero Database Transactions Held During HTTP:**
   - Checks `DatabaseTransactionManager::is_in_transaction()` before dispatch (and before any retry). If a database transaction is open on the connection, `SecureHttpClient` refuses to perform network I/O and fails closed to `PROVIDER_UNAVAILABLE`.
6. **Memory Hygiene:**
   - Wipes the serialized JSON request body, raw token buffer, and `Authorization` header string via `sodium_memzero()` in a `finally` block immediately after the HTTP call completes.

---

## 4. Server-Side Credential Storage (`ProviderCredentialResolver`)

- **Configuration Sources (`K1` / `K2`):**
  - `WPIG_API_IR_TOKEN`: API.ir Bearer token (defined in `wp-config.php` or environment variable).
  - `WPIG_ZOHAL_TOKEN`: Zohal Bearer token (defined in `wp-config.php` or environment variable).
- **Security Guarantees:**
  - Never stored in `wp_options` or any database table (`SettingsRepository` rejects credential keys with `ValidationException::CODE_INVALID_SETTING`).
  - Tokens must be `16..512` printable ASCII characters (`^[\x21-\x7E]{16,512}$`).
  - Explicitly rejects any token that matches a WordPress salt constant (`AUTH_KEY`, `SECURE_AUTH_KEY`, `LOGGED_IN_KEY`, `NONCE_KEY`, `AUTH_SALT`, `SECURE_AUTH_SALT`, `LOGGED_IN_SALT`, `NONCE_SALT`).
  - Returns tokens wrapped in `SensitiveValue`, blocks PHP serialization, and redacts `__debugInfo()` and `__toString()`.

---

## 5. Deterministic Failure Classification & Retry Rules

| Condition | HTTP Status / Payload Signal | Mapped `VerificationFailureCategory` | Target `wpig_verifications.state` | Retryable (Shahkar)? | Retryable (SmsOTP)? |
| --- | --- | --- | --- | --- | --- |
| Confirmed ownership match | HTTP 2xx + verified boolean `true` | `NONE` | `VERIFIED` | No | N/A (`DELIVERED`) |
| Confirmed ownership mismatch | HTTP 2xx + verified boolean `false` | `IDENTITY_MISMATCH` | `REJECTED` | No | N/A |
| Missing/invalid token or HTTP 401/403 | `401`, `403`, or missing `WPIG_*_TOKEN` | `PROVIDER_AUTH_FAILED` | `UNAVAILABLE` | No | No |
| Insufficient provider credit / quota | `402` or Zohal credit error code | `PROVIDER_QUOTA_EXCEEDED` | `UNAVAILABLE` | No | No |
| Provider rate limiting | `429` or rate-limit error code | `RATE_LIMITED` | `UNAVAILABLE` | No | No |
| Transport / read timeout | `cURL error 28`, `408`, `504` | `PROVIDER_TIMEOUT` | `UNAVAILABLE` | **Yes (bounded `0..2`)** | **Never (`0`)** |
| Upstream outage / 5xx | `500`, `502`, `503` (incl. Zohal `503 + result=6`) | `PROVIDER_UNAVAILABLE` | `UNAVAILABLE` | **Yes on `502`/`503`/`504` (`0..2`)** | **Never (`0`)** |
| Input format rejection | `400`, `422` (incl. Zohal `400 + result=6`) | `INVALID_INPUT` | `INVALID_INPUT` | No | No |
| Malformed JSON, redirect, wrong Content-Type, oversized body, contradictory fields, or PII in `provider_reference` | Any | `PROVIDER_MALFORMED_RESPONSE` | `UNAVAILABLE` | No | No |

---

## 6. P02-B Security Regression Results (Section 11)

1. **Temporary OTP HMAC Sentinel (`PENDING_HMAC_SENTINEL`):**
   - `OtpChallengeRepository::create_challenge_with_rate_limit()` now verifies the reloaded challenge row before committing the transaction, asserting that `code_hmac` is a valid 64-character lowercase hex digest equal to the computed `wpig:v1:otp_challenge` HMAC and never equal to `PENDING_HMAC_SENTINEL`. If this check fails, the transaction throws `StorageException::CODE_DATABASE_ERROR` and rolls back.
   - `OtpChallengeRepository::verify_and_consume_or_record_failure()` also checks for `PENDING_HMAC_SENTINEL` or non-hex `code_hmac` under `SELECT ... FOR UPDATE`; if encountered, it transitions the row to `SUPERSEDED` and fails closed (`ALREADY_TERMINAL` / `OTP_EXPIRED`).
2. **Cross-Repository Transaction Ownership (`DatabaseTransactionManager`):**
   - Identified and fixed a subtle MariaDB nested-transaction hazard: previously, `OtpChallengeRepository`, `ProfileRepository`, and `VerificationEvidenceRepository` each tracked `$this->transaction_depth` per repository instance. When `OtpChallengeService::verify_challenge()` started a transaction on `OtpChallengeRepository` and then called `ProfileAccessBoundary::record_own_mobile_verified()` -> `ProfileRepository::record_mobile_verified()`, `ProfileRepository::run_in_transaction()` had `$this->transaction_depth === 0` and issued a second `START TRANSACTION` on the same `wpdb` connection (which in MySQL/MariaDB implicitly commits the outer transaction!).
   - Implemented `WPIG\Storage\DatabaseTransactionManager`, which tracks transaction nesting depth per `wpdb` connection instance (`spl_object_id($wpdb)`), and delegated `run_in_transaction()` in all three repositories to `DatabaseTransactionManager::run()`.
   - Added `DatabaseTransactionManager::assert_same_connection()` in `OtpChallengeService::verify_challenge()` and verified via a real MariaDB integration test (`ProviderAdaptersIntegrationTest::test_real_db_cross_repository_transaction_ownership_preventing_implicit_commit_and_blocking_http_in_tx`) that an exception thrown inside `ProfileRepository::record_mobile_verified()` rolls back the `CONSUMED` challenge state in MariaDB to `PENDING`.
3. **Spoof-Resistant Client IP Resolution (`ClientIpResolver`):**
   - Implemented `WPIG\Security\ClientIpResolver`: by default (`$trusted_proxy_ips = []`), it trusts **only** `$_SERVER['REMOTE_ADDR']` and ignores all client-spoofable forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, etc.).
   - When an explicit `$trusted_proxy_ips` list is configured and `REMOTE_ADDR` matches a trusted proxy, `X-Forwarded-For` is parsed **right-to-left** (returning the rightmost non-trusted-proxy IP literal) and canonicalized via `IdentityFingerprinter::normalize_ip()`.

---

## 7. Live Provider Readiness & Remaining Prerequisites

- **Live Provider Test Status:** All unit and WordPress/MariaDB integration tests use deterministic synthetic fixtures and WordPress `pre_http_request` interception. **No live network calls** were made to `s.api.ir` or `service.zohal.io`, and `live_connectivity_verified` is reported as `false`.
- **Prerequisites Before Live Production Calls (`D11`, `DS-5`, `OA-01`..`OA-12`):**
  1. Merchant account entitlements, static egress IP allowlisting for Zohal (`OA-06`), and staging verification of API.ir error code catalogue (`OA-09`) and Zohal `Authorization: Bearer` header (`OA-01`).
  2. Pluggable SMS OTP provider configuration when Zohal is selected as the Shahkar provider.
