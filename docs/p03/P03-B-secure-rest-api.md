# Phase P03-B: Secure REST API (`wpig/v1`)

**Branch:** `feat/p03-admin-onboarding`  
**Controller:** `WPIG\Rest\VerificationRestController`

---

## 1. Namespace & Endpoints
- `GET /wpig/v1/me/verification-status`: Returns current logical milestone, consent status, and allowed next actions.
- `GET /wpig/v1/verification/capabilities`: Returns generic capability readiness (`mobile_otp`, `shahkar`, `default_provider`, `sandbox_mode`).
- `POST /wpig/v1/verification/consent`: Records explicit, purpose-specific consent in `ConsentRepository`.
- `POST /wpig/v1/verification/mobile/request-otp`: Issues and delivers an OTP challenge via `VerificationWorkflowService`.
- `POST /wpig/v1/verification/mobile/verify-otp`: Verifies an OTP challenge and establishes `mobile_verified_at`.
- `POST /wpig/v1/verification/identity/verify`: Executes Shahkar verification and optional atomic identity binding via `VerificationWorkflowService`.

## 2. Security, Bootstrap & Caching
- Registered in production via `Plugin::boot()` on `rest_api_init` (no fatal errors when optional provider credentials are absent).
- Every route enforces an explicit `permission_callback` requiring an authenticated WordPress user.
- Cookie-authenticated requests are protected by WordPress REST nonces (`X-WP-Nonce`).
- Actor `wp_user_id` and `blog_id` are derived exclusively from `AuthenticationContext` / WordPress.
- All responses set `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Pragma: no-cache`.
- Plaintext OTPs, provider credentials, authority secrets, and internal HMACs are never returned.

## 3. Closure Evidence
- **503 Root Cause:** `Plugin::boot()`'s `rest_api_init` callback registered `wpig/v1` routes first (using `WordPressKeyProvider` without test `WPIG_ENC_KEY_ID`, throwing `CryptoException` -> `503`), and `register_rest_route()`'s default `$override = false` prevented the test fixture's fake-provider controller from replacing them.
- **Fix:** Added `bool $override = false` to `VerificationRestController::register_routes()` so `VerificationRestApiIntegrationTest` can override routes cleanly without clearing unrelated `rest_api_init` hooks.
- **Verification:** `VerificationRestApiIntegrationTest` (`2 tests, 13 assertions`) and the full WordPress/MariaDB integration suite (`39 tests, 734 assertions`) pass.
