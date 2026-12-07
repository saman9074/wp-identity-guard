# Phase P03-E: Real Browser E2E, WooCommerce Integration & User Experience Validation

**Branch:** `feat/p03-admin-onboarding`
**Environment:** WordPress `7.0.2`, PHP `8.3.33`, MariaDB `10.11.18`, WooCommerce `11.3.1` (Docker)
**Browser:** Google Chrome `158.0.8127.107` via `playwright-core` (headless)

---

## 1. Browser Smoke Test Results (`tests/E2E/browser-smoke.mjs`)
- **WordPress Home & Login:** `homeTitle = "WPIG Disposable Test"`, `customerLoggedIn = true`.
- **Shortcode (`[wp_identity_guard]`):** Widget visible, `wpig-verification.js` & `wpig-verification.css` & `wpigVerificationData` loaded.
- **JavaScript & REST Consent Interaction:** Checking consent and clicking `Confirm Consent` dispatched `POST /wp-json/wpig/v1/verification/consent` -> HTTP `201`, UI updated to `"Consent recorded. You may now request a verification code."`.
- **Responsive Viewports:** `375x812` (`mobileOverflow: false`), `768x1024` (`tabletOverflow: false`), `1440x900` (`desktopOverflow: false`).
- **WooCommerce `11.3.1` My Account:** `Identity Verification` menu item visible, clicking navigated to `http://127.0.0.1:8889/my-account/identity-verification/` with HTTP `200`, shared verification widget rendered.
- **WordPress User Profile:** Widget rendered on `/wp-admin/profile.php`.
- **Gutenberg Editor & Frontend:** `wp-identity-guard/verification` registered in `wp.blocks.getBlockTypes()` on `post-new.php?post_type=page` and rendered on `/wpig-block-test/`.
- **Console Errors / Network Failures:** `0` console errors, `0` network failures.
- **Screenshots:** Saved to ignored `test-artifacts/p03-e/` (`01-home.png` .. `09-gutenberg-frontend.png`).

## 2. Defects Found & Fixed During Browser Testing
1. **WooCommerce Endpoint 404:** `/my-account/identity-verification/` returned `404` because `woocommerce_get_query_vars` was not hooked. Fixed in `WooCommerceAccountIntegration::add_wc_query_vars()`.
2. **Gutenberg Block Inserter Discovery:** `wp-identity-guard/verification` was registered server-side in PHP but absent from `window.wp.blocks.getBlockTypes()` in the block editor. Fixed by adding `assets/js/wpig-block-editor.js` and `VerificationUiController::enqueue_block_editor_assets()`.

## 3. Quality Gates & Remaining Scope
- **Unit Tests (`composer test:unit`):** `68 tests, 1175 assertions, 0 failures, 0 errors` — **PASS**.
- **Integration Tests (`phpunit --testsuite integration`):** `43 tests, 760 assertions, 0 failures, 0 errors` — **PASS**.
- **Remaining:** Full browser click-through of OTP + Shahkar + Binding (with fake HTTP transport) and Persian/RTL locale pack screenshots can be layered onto `tests/E2E/browser-smoke.mjs` as needed.
