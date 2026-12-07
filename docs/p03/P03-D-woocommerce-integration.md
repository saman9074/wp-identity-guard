# Phase P03-D: Optional WooCommerce My Account Integration

**Branch:** `feat/p03-admin-onboarding`  
**Class:** `WPIG\Integrations\WooCommerce\WooCommerceAccountIntegration`

---

## 1. Optional Dependency & Endpoint
- Registers only when WooCommerce is active (`class_exists('WooCommerce') || function_exists('WC')`).
- Adds My Account endpoint `identity-verification` (`add_rewrite_endpoint`, `query_vars`, `woocommerce_account_menu_items` before `customer-logout`).
- Reuses `VerificationUiController::render_widget()` and `wpig/v1` REST endpoints.
- Does **not** flush rewrite rules on every request, does **not** modify checkout/orders/payments, and stores **zero** identity data in WooCommerce customer meta or sessions.

## 2. Testing & Limitations
- `WooCommerceAccountIntegrationTest` verifies optional absence safety, menu ordering, query var registration, and anonymous vs authenticated rendering in WordPress/MariaDB Docker.
- Note: Full WooCommerce plugin runtime and headless browser E2E tests were not executed in this container.
