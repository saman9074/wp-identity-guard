# Phase P03-A: Admin Onboarding, Settings & Provider Configuration

**Branch:** `feat/p03-admin-onboarding`  
**Base Release:** `v0.2.0-alpha.1`

---

## 1. Admin Navigation & Onboarding
- WordPress Admin menu: **WP Identity Guard** (`manage_wpig_settings` / `view_wpig_reports`).
- Tabbed sections: `Overview`, `Environment`, `Database`, `Cryptography`, `Providers & Onboarding`, `General Settings`, `Security Diagnostics`.
- Accessible, responsive, RTL-ready (`dir="rtl"` / `wpig-admin-rtl`), zero external CDNs or JS frameworks.

## 2. Supported Providers & Credential Configuration
- **API.ir (`api_ir`):** Shahkar, Shahkar Lite, and SMS OTP. Token: `WPIG_API_IR_TOKEN` (in `wp-config.php` or environment variable).
- **Zohal (`zohal`):** Shahkar only (SMS OTP is **not supported** by Zohal). Token: `WPIG_ZOHAL_TOKEN`.
- **None (`none`):** Generic identity-verification settings only; no Iranian provider credentials required to activate or configure general settings.
- Provider tokens are **never** stored in `wp_options` or exposed in diagnostics.

## 3. Readiness States & Security Controls
- Distinguishes installed, environment/HTTPS, security keys, provider selection, credential presence, local configuration, live-tested (`Not yet tested`), and customer-facing workflow (`Unavailable in P03-A`).
- Enforces `manage_wpig_settings`, WordPress nonces (`wp_verify_nonce`), `SettingsRepository::update_general_settings()` validation, and context-appropriate output escaping (`esc_html`, `esc_attr`).

## 4. Test Results & Known Limitations
- All unit tests (`68 tests, 1175 assertions`), WordPress/MariaDB integration tests (`37 tests, 721 assertions`, including `AdminSettingsAndDiagnosticsIntegrationTest`), PHPCS, PHPStan Level 6, and security scans pass.
- Customer-facing verification forms and public REST/AJAX endpoints are not yet implemented (planned for P03-B+).
