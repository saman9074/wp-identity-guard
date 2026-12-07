# P03-E Browser, WooCommerce & Full Identity Verification E2E Validation

## Scope & Environment

- **Plugin:** WP Identity Guard Free (`wp-identity-guard-public`)
- **Branch:** `feat/p03-admin-onboarding`
- **WordPress:** `7.0.2` (Docker container `wpig-dev-wordpress-1`, `http://127.0.0.1:8889`)
- **Database:** MariaDB `10.11.18` (`wpig-dev-db-1`)
- **WooCommerce:** `11.3.1` (active alongside WP Identity Guard Free)
- **Browser Engine:** Google Chrome `158.0.8127.107` driven by `playwright-core`
- **Test Harness:** Isolated Docker-only mu-plugin (`/var/www/html/wp-content/mu-plugins/wpig-e2e-harness.php`) with synthetic `WPIG_API_IR_TOKEN`, 64-char hex test keys, and deterministic `pre_http_request` mocks for `s.api.ir/api/sw1/SmsOTP` and `s.api.ir/api/sw1/Shahkar` (zero live SMS or external Shahkar traffic).

## Browser Smoke & WooCommerce Runtime (`tests/E2E/browser-smoke.mjs`)

- Authenticated customer session (`customer` role) verified on WordPress frontend, `[wp_identity_guard]` shortcode page, WordPress User Profile, WooCommerce My Account (`/my-account/` and `/my-account/identity-verification/` returning HTTP `200`), and Gutenberg block frontend rendering.
- Responsive layout verified at `375x812` (mobile), `768x1024` (tablet), and `1440x900` (desktop) with `0` horizontal overflow.
- Consent submission verified via REST (`HTTP 201`).

## Full Browser Verification Workflow (`tests/E2E/verification-flow.mjs`)

Executed against `http://127.0.0.1:8889` with real Chrome 158:

1. **Initial State & Consent:**
   - Consent checkbox initially unchecked (`consentInitiallyUnchecked: true`).
   - Submitting consent calls REST `POST /wp-json/wp-identity-guard/v1/me/consent` -> `HTTP 201` (`consentStatus: 201`).
2. **OTP Request & Secret Non-Disclosure:**
   - Submitting synthetic mobile number triggers `POST /wp-json/wp-identity-guard/v1/me/otp/request` -> `HTTP 200` (`otpRequestStatus: 200`).
   - Confirmed OTP value is never leaked in the REST response (`otpLeakedInResponse: false`).
3. **OTP Verification & Replay Rejection:**
   - Submitting the synthetic OTP triggers `POST /wp-json/wp-identity-guard/v1/me/otp/verify` -> `HTTP 200` (`otpVerifyStatus: 200`, `otpVerified: true`).
   - OTP input field is cleared after verification (`otpInputCleared: true`).
   - Replaying the same OTP is rejected with `HTTP 400` (`otpReplayRejectedStatus: 400`).
4. **Shahkar Verification & Evidence-Backed Identity Binding:**
   - Submitting synthetic test national code triggers `POST /wp-json/wp-identity-guard/v1/me/shahkar/verify` -> `HTTP 200` (`shahkarBindStatus: 200`).
   - Final milestone reaches `IDENTITY_BOUND` (`finalMilestone: "IDENTITY_BOUND"`), and national code input is cleared (`ncInputCleared: true`).
5. **Refresh State Persistence Fix (`assets/js/wpig-verification.js`):**
   - `initWidget()` now hydrates state from `GET /wp-json/wp-identity-guard/v1/me/verification-status` on page load.
   - Reloading the page preserves `"Identity verification completed and bound."` (`refreshedStatusText`) and keeps the bind action disabled (`refreshedBindButtonDisabled: true`).
6. **Gutenberg Editor Insert, Save & Reload:**
   - Inserted `wp-identity-guard/verification` block in Gutenberg editor, saved post, and reloaded editor/frontend (`gutenbergSavedAndReloadedValid: true`).

## Screenshots (Local Ignored Artifacts: `test-artifacts/p03-e/`)

- `01-home.png` through `09-gutenberg-frontend.png` (smoke, WooCommerce My Account, responsive, Gutenberg)
- `10-e2e-bound.png` (completed `IDENTITY_BOUND` state in browser)
- `11-e2e-refreshed-bound.png` (state persisted after full page reload)
- `12-e2e-gutenberg-saved.png` (Gutenberg editor save & reload verification)

## Reproduction Commands

```bash
# Static analysis, coding standards, unit tests, and security scans
composer validate --strict
composer lint
composer cs
composer stan
composer test:unit
composer scan:sensitive
composer audit --no-interaction

# Browser E2E verification workflow (requires running Docker stack + playwright-core)
node tests/E2E/verification-flow.mjs
```
