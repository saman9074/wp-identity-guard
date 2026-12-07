# Phase P03-C: User Verification UI, WordPress Profile, Shortcode & Gutenberg Block

**Branch:** `feat/p03-admin-onboarding`  
**Controller:** `WPIG\Presentation\VerificationUiController`

---

## 1. Entry Points
- **Shortcode:** `[wp_identity_guard]` (optional `title` attribute).
- **Gutenberg Block:** `wp-identity-guard/verification` (server-rendered via `render_block()`).
- **WordPress User Profile:** `show_user_profile` / `edit_user_profile` (self-service widget for own profile; read-only non-impersonation notice for other users).

## 2. Security, Assets & Accessibility
- Local assets only (`assets/css/wpig-verification.css`, `assets/js/wpig-verification.js`), enqueued only when rendered.
- Uses WordPress REST nonces (`wp_create_nonce('wp_rest')`) and `wpig/v1` endpoints.
- Never stores national codes, mobile numbers, or OTPs in `localStorage`/`sessionStorage` or URLs, and clears sensitive inputs after submission.
- Supports RTL/LTR (`dir="rtl"` / `dir="ltr"`), `role="status"` / `aria-live="polite"`, and multiple instances per page.
- **Note:** Browser/E2E visual tests were not executed; PHP rendering and WordPress integration tests (`VerificationUiIntegrationTest`) were executed in Docker.
