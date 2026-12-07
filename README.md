# WP Identity Guard

**Open-source identity verification workflows for WordPress and WooCommerce.**

[![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE)
[![PHP >= 8.3](https://img.shields.io/badge/PHP-%3E%3D%208.3-777bb4.svg)](https://www.php.net/)
[![WordPress >= 6.9](https://img.shields.io/badge/WordPress-%3E%3D%206.9-21759b.svg)](https://wordpress.org/)
[![WooCommerce >= 10.8 (Optional)](https://img.shields.io/badge/WooCommerce-%3E%3D%2010.8%20(Optional)-7f54b3.svg)](https://woocommerce.com/)
[![Release: v0.3.0-alpha.1](https://img.shields.io/badge/Release-v0.3.0--alpha.1-orange.svg)](https://github.com/saman9074/wp-identity-guard/releases/tag/v0.3.0-alpha.1)
[![Status: Developer Alpha](https://img.shields.io/badge/Status-Developer%20Alpha-yellow.svg)](CHANGELOG.md)

WP Identity Guard provides privacy-conscious identity verification infrastructure and user-facing verification workflows directly inside WordPress. Instead of forcing users into a separate external portal, it embeds self-service verification into WordPress Profile screens, shortcodes, Gutenberg blocks, and optionally WooCommerce My Account.

> [!WARNING]
> **Developer Alpha (`v0.3.0-alpha.1`) — Not for Production Identity Verification**
>
> - This release is an **Interactive Verification Developer Alpha** intended for evaluation, testing, and community contributions.
> - **It is not approved for production identity verification.**
> - Live **API.ir** and **Zohal** provider operations have **not** been validated against production endpoints.
> - All automated E2E and integration tests were executed using deterministic synthetic provider responses and isolated mocks — **zero live SMS or Shahkar requests were sent**.

---

## Table of Contents

- [Product Features](#product-features)
- [Supported Integrations](#supported-integrations)
- [Quick Start](#quick-start)
- [Security Key Configuration](#security-key-configuration)
- [Provider Configuration](#provider-configuration)
- [Using the Verification Interface](#using-the-verification-interface)
- [Verification Flow](#verification-flow)
- [Requirements and Compatibility](#requirements-and-compatibility)
- [Architecture and Security](#architecture-and-security)
- [Privacy and Data Handling](#privacy-and-data-handling)
- [Testing and Engineering Quality](#testing-and-engineering-quality)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Product Features

### WordPress Integration
- **WordPress Profile Section:** Displays the user's current verification status and self-service workflow directly on their profile screen.
- **Universal Shortcode:** Embed the verification widget on any post or page with `[wp_identity_guard]`.
- **Gutenberg Block:** Native **Identity Verification** (`wp-identity-guard/verification`) block for the WordPress block editor.
- **Optional WooCommerce My Account:** Adds an **Identity Verification** tab (`/my-account/identity-verification/`) when WooCommerce is active, without requiring WooCommerce or modifying checkout/payment flows.
- **No Standalone Dashboard Required:** Reuses native WordPress authentication and account surfaces.

### Verification Workflows
- **Explicit Consent:** Requires recorded, purpose-bound user consent before initiating verification steps.
- **Mobile OTP Request & Verification:** CSPRNG OTP generation, HMAC-SHA-256 storage, attempt limits, cooldowns, and replay rejection.
- **Supported Shahkar Verification:** Matches Iranian mobile numbers against 10-digit national codes via configured provider adapters.
- **Evidence-Backed Identity Binding:** Issues single-use authority grants only after verified provider evidence, persisting permanent account bindings (`BOUND`) separately from freshness state.
- **Server-Authoritative Status & REST API:** Authenticated `wpig/v1` REST endpoints with cookie-nonce protection, `Cache-Control: no-store` headers, and page-reload status hydration.

### Administration
- **Provider Selection & Settings:** Native **WP Admin → Identity Guard** settings screen with a strict non-sensitive settings allowlist.
- **Credential Readiness & Safe Diagnostics:** Inspects PHP, WordPress, WooCommerce, HTTPS, database schema, cryptographic key readiness, and provider credential presence without exposing secrets.

### Security Foundations
- **AEAD Encryption (`libsodium`):** Encrypts sensitive identity attributes (`XChaCha20-Poly1305-IETF`) with 6-segment canonical Associated Data (AAD).
- **Purpose-Separated HMAC Fingerprints:** Keyed `HMAC-SHA-256` indexing with strict separation from encryption keys and zero fallback to WordPress salts.
- **Rate Limiting & Concurrency Locks:** Per-user and per-IP hourly limits plus MariaDB/MySQL row and advisory locks (`GET_LOCK()`).
- **Least-Privilege Authorization:** Custom capabilities (`manage_wpig_settings`, `view_wpig_reports`, `review_wpig_verification`) restricted to administrators by default.
- **Multisite-Aware Storage Isolation:** Per-site table prefixes and `blog_id` scoping in AAD and database queries (note: network-wide multisite activation is not supported; see [Requirements and Compatibility](#requirements-and-compatibility)).
- **Data Minimization:** Zero plaintext OTPs or provider credentials in the database or REST responses.

> [!NOTE]
> **Incomplete / Planned Features:** Bank card ownership verification (**CardMatch**), **international verification methods**, **checkout verification restrictions**, and **live external provider certification** are not implemented in `v0.3.0-alpha.1`.

---

## Supported Integrations

| Integration | Current Status | Notes |
|---|---|---|
| **WordPress Profile** | Implemented | Verified in PHP integration & Chrome E2E |
| **Shortcode (`[wp_identity_guard]`)** | Implemented | Verified in PHP integration & Chrome E2E |
| **Gutenberg Block (`wp-identity-guard/verification`)** | Implemented | Editor insert, save/reload & frontend verified |
| **WooCommerce My Account** | Implemented (Optional) | Requires WooCommerce `>= 10.8`; safe when disabled |
| **Authenticated REST API (`wpig/v1`)** | Implemented | Cookie-nonce authenticated self-service routes |
| **CardMatch (Bank Card Verification)** | Not implemented | Planned for future phase |
| **Checkout Restrictions** | Not implemented | Not part of Free `v0.3.0-alpha.1` |
| **International Verification Methods** | Planned | Planned for P04 |

---

## Quick Start

### Option 1: Install via WordPress Admin
1. Download `wp-identity-guard-v0.3.0-alpha.1.zip` from the [GitHub Releases](https://github.com/saman9074/wp-identity-guard/releases/tag/v0.3.0-alpha.1) page.
2. Open **WordPress Admin** and navigate to **Plugins → Add New Plugin → Upload Plugin**.
3. Upload `wp-identity-guard-v0.3.0-alpha.1.zip` and click **Install Now**.
4. Click **Activate Plugin**.
5. Open **WP Admin → Identity Guard** to review environment diagnostics, security key readiness, and provider settings.

### Option 2: Install via WP-CLI
```bash
wp plugin install https://github.com/saman9074/wp-identity-guard/releases/download/v0.3.0-alpha.1/wp-identity-guard-v0.3.0-alpha.1.zip --activate
```

---

## Security Key Configuration

WP Identity Guard **never** stores cryptographic keys in `wp_options` and **never** derives keys from WordPress salts (`AUTH_KEY`, `SECURE_AUTH_KEY`, etc.).

- **Activation without keys is permitted:** Admin settings and generic status endpoints remain accessible, while all cryptographic and sensitive verification operations **fail closed** until valid keys are configured.
- **Strict key separation:** `WPIG_ENC_KEY` and `WPIG_HMAC_KEY` must be **distinct** 256-bit (32-byte) high-entropy keys.
- **Supported encodings:** `base64:<44-character-standard-base64>` (recommended) or a 64-character hexadecimal string.
- **Key IDs:** `WPIG_ENC_KEY_ID` is required; `WPIG_HMAC_KEY_ID` is recommended (defaults to `hmac_v1` if omitted).

Generate two distinct 256-bit keys via PHP CLI:
```bash
php -r 'echo "base64:" . base64_encode(random_bytes(32)) . PHP_EOL;'
php -r 'echo "base64:" . base64_encode(random_bytes(32)) . PHP_EOL;'
```

Add them to `wp-config.php` (above `/* That's all, stop editing! */`) or set them as server environment variables:
```php
define( 'WPIG_ENC_KEY', 'base64:<replace-with-32-byte-base64-encryption-key>' );
define( 'WPIG_ENC_KEY_ID', 'k2026_01' );

define( 'WPIG_HMAC_KEY', 'base64:<replace-with-distinct-32-byte-base64-hmac-key>' );
define( 'WPIG_HMAC_KEY_ID', 'h2026_01' );

// Optional: read-only previous keys for decryption / lookup during key rotation
// define( 'WPIG_ENC_KEYS_PREVIOUS', '' );
// define( 'WPIG_HMAC_KEYS_PREVIOUS', '' );
```

> [!CAUTION]
> - **Never** commit real keys or `wp-config.php` to version control.
> - **Losing `WPIG_ENC_KEY`** (without retaining it in `WPIG_ENC_KEYS_PREVIOUS`) renders previously encrypted identity attributes permanently undecryptable.

---

## Provider Configuration

Provider credentials are configured strictly server-side via `wp-config.php` constants or environment variables — never in frontend forms or `wp_options`.

| Provider | Supported Capabilities | Credential Constant / Env Var | Live Status |
|---|---|---|---|
| **API.ir** (`api_ir`) | Shahkar, Shahkar Lite, SMS OTP | `WPIG_API_IR_TOKEN` | Tested with offline/isolated mocks only (live endpoint unverified) |
| **Zohal** (`zohal`) | Shahkar | `WPIG_ZOHAL_TOKEN` | Tested with offline/isolated mocks only (live endpoint unverified; no SMS OTP endpoint) |

Example `wp-config.php` configuration:
```php
define( 'WPIG_API_IR_TOKEN', '<replace-with-api-ir-bearer-token>' );
// define( 'WPIG_ZOHAL_TOKEN', '<replace-with-zohal-bearer-token>' );
```

Having a provider selected and credentials present indicates **configuration readiness only** — it does **not** certify live external provider connectivity.

---

## Using the Verification Interface

All verification surfaces share the same widget (`assets/js/wpig-verification.js`, `assets/css/wpig-verification.css`) and hydrate authoritative state from the server on load:

- **WordPress Profile:** Authenticated users see the **Identity Verification** section on their WordPress Profile screen (`wp-admin/profile.php`).
- **Shortcode:** Add `[wp_identity_guard]` to any WordPress page or post to render the self-service workflow for logged-in users.
- **Gutenberg Block:** In the block editor, search for **Identity Verification** (`wp-identity-guard/verification`) under the **Widgets** category and insert it into any page.
- **WooCommerce My Account (Optional):** When WooCommerce (`>= 10.8`) is active, an **Identity Verification** item appears in the My Account navigation (`/my-account/identity-verification/`). If the endpoint returns 404 immediately after first activation, visit **Settings → Permalinks** once to refresh rewrite rules. Checkout and payment processing are never modified.

---

## Verification Flow

The currently implemented interactive verification workflow follows this server-enforced sequence:

1. **Authenticate with WordPress:** Anonymous users cannot access self-service verification endpoints.
2. **Record Explicit Consent:** The user reviews the privacy notice and submits consent (`POST /wp-json/wpig/v1/verification/consent`).
3. **Request Mobile OTP:** Requests an SMS OTP challenge (`POST /wp-json/wpig/v1/verification/mobile/request-otp`).
4. **Confirm Mobile Possession:** Submits the OTP code (`POST /wp-json/wpig/v1/verification/mobile/verify-otp`). Replaying a used OTP is rejected.
5. **Identity Verification Inquiry:** Submits national code and mobile number (`POST /wp-json/wpig/v1/verification/identity/verify`) to the configured Shahkar provider.
6. **Evidence-Backed Binding:** On a verified match, an internal single-use authority grant binds the identity (`IDENTITY_BOUND`) in `wpig_profiles`.
7. **Authoritative Status Retrieval:** Refreshing the page queries `GET /wp-json/wpig/v1/me/verification-status` and preserves the completed state.

> [!IMPORTANT]
> **Phone-number possession verification (OTP) is not equivalent to legal identity verification.** Additionally, WP Identity Guard separates permanent account binding (`BOUND`) from verification freshness (`EXPIRED`), and Iranian Shahkar requirements apply only to Iranian provider adapters — future international methods will use their own regional adapters.

---

## Requirements and Compatibility

- **PHP:** `>= 8.3`
- **Required PHP Extensions:** `ext-sodium` (with `xchacha20poly1305_ietf`), `ext-json`, `ext-mbstring`, `ext-openssl`
- **WordPress:** `>= 6.9`
- **Database:** MariaDB `>= 10.6` or MySQL `>= 8.0` (`InnoDB`, `utf8mb4`)
- **WooCommerce (Optional):** `>= 10.8`
- **HTTPS:** Required for live verification workflows
- **Multisite:** Storage tables, AAD, and queries enforce `blog_id` isolation for single-site and per-site installations, while **network-wide multisite activation is not supported**.

---

## Architecture and Security

WP Identity Guard follows a layered, fail-closed architecture:

- **Native WordPress Integration:** Hooks (`Plugin`, `AdminController`, `VerificationUiController`, `WooCommerceAccountIntegration`) with a built-in PSR-4 autoloader (zero runtime Composer dependencies in the release ZIP).
- **Secure REST Layer (`WPIG\Rest\VerificationRestController`):** Server-derived user/site context, cookie-nonce enforcement, and `Cache-Control: no-store`.
- **Domain Workflow & OTP Engine (`WPIG\Verification\*`):** Transactional OTP challenges, state machine, and MariaDB `GET_LOCK` advisory locking.
- **Hardened Provider Transport (`WPIG\Providers\*`):** HTTPS-only allowlists, SSRF/DNS validation, IP pinning, bounded payloads (`64 KiB`), and `SensitiveValue` memory wiping.
- **Encrypted Storage & Audit (`WPIG\Storage\*`, `WPIG\Security\*`, `WPIG\Audit\*`):** `XChaCha20-Poly1305-IETF` encryption, keyed HMAC fingerprints, and append-only audit events.

For deeper technical details, see [docs/security-and-architecture.md](docs/security-and-architecture.md) and [docs/releases/v0.3.0-alpha.1-release-readiness.md](docs/releases/v0.3.0-alpha.1-release-readiness.md).

---

## Privacy and Data Handling

- **Purpose-Bound Consent:** Sensitive identity processing requires an active, unrevoked consent record in `wpig_consents`.
- **Encrypted Storage & HMAC Matching:** Identity attributes are AEAD-encrypted at rest; uniqueness and lookups use keyed `HMAC-SHA-256`.
- **Data Minimization:** Full card PANs, plaintext OTPs, and API tokens are never stored in the database.
- **WordPress Privacy Integration:** Hooks into **Tools → Export Personal Data** (masked summaries only) and **Tools → Erase Personal Data** (clears `UNBOUND` PII while retaining `BOUND` anti-abuse bindings).
- **Audit Logging & Non-Destructive Uninstall:** Security events are logged in `wpig_audit_events`; deactivation and default uninstallation preserve data (`erase_on_uninstall = false`).

> [!NOTE]
> WP Identity Guard is privacy-conscious software, **not** legal certification or guaranteed GDPR/regulatory compliance. Because WordPress runs in a shared PHP/database environment, a database administrator with direct SQL access or a compromised administrator/plugin with code execution privileges can access runtime memory or configuration constants. Data retention pruning remains disabled by default until legal retention periods are finalized.

---

## Testing and Engineering Quality

Verified baseline for `v0.3.0-alpha.1`:

- **Unit Tests:** `68` PHPUnit tests, `1,175` assertions (`composer test:unit`)
- **Integration Tests:** `43` WordPress/MariaDB integration tests, `760` assertions (WordPress `7.0.2`, MariaDB `10.11.18`)
- **Browser E2E:** Real Chrome `158` via `playwright-core` against WordPress `7.0.2` and WooCommerce `11.3.1` (using isolated synthetic mocks; see [P03-E Validation](docs/p03/P03-E-browser-and-woocommerce-validation.md))
- **Static & Security Gates:** PHPStan Level 6 (`0` errors across `72` files), WordPress Coding Standards (`phpcs`), `composer audit` (`0` advisories), and `composer scan:sensitive` (`0` findings)
- **Distribution Checks:** Clean ZIP installation, upgrade validation from `v0.2.0-alpha.1`, and RTL layout checks (`0` overflow; `.po`/`.mo` Persian catalogs not yet bundled)
- **GitHub Actions Status:** Remote GitHub-hosted CI is currently blocked by an account-level billing issue; all quality gates were executed locally and in Docker.

Run local developer checks:
```bash
composer install
composer validate --strict
composer lint
composer cs
composer stan
composer test:unit
composer scan:sensitive
composer audit --no-interaction
composer build:zip
```

---

## Roadmap

- **P01 — Foundation:** Completed (`v0.1.0-alpha.1`)
- **P02 — Verification Backend:** Completed (`v0.2.0-alpha.1`)
- **P03 — Admin UX, REST API, WordPress UI, WooCommerce & Browser E2E:** Completed for Developer Alpha (`v0.3.0-alpha.1`)
- **P04 — International Free Capabilities:** Planned
- **Future — CardMatch & Additional Providers:** Not implemented

The long-term objective of WP Identity Guard Free is a genuinely useful, globally applicable, open-source identity verification plugin for WordPress — regional adapters like Shahkar are modular provider implementations, not global assumptions.

---

## Contributing

Contributions are welcome! Please review:
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- [SECURITY.md](SECURITY.md) (for private security vulnerability reporting)
- [LICENSE](LICENSE)

Areas where help is especially valuable: testing, documentation, translations (`.pot`/`.po`/`.mo` catalogs), accessibility, international verification adapters, and security reviews.

> [!CAUTION]
> **Never** post real national codes, mobile numbers, bank card numbers, OTPs, or API tokens in GitHub issues, pull requests, or test fixtures. Always use synthetic test data.

---

## License

Copyright (C) 2026 ArcaneTeam and contributors.

WP Identity Guard is free software licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE) for details.
