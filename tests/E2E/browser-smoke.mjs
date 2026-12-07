import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const playwrightPath = process.env.WPIG_PLAYWRIGHT_PATH || '/tmp/wpig-pw/node_modules/playwright-core';
const { chromium } = require(playwrightPath);

const BASE_URL = process.env.WPIG_BASE_URL || 'http://127.0.0.1:8889';
const CHROME_PATH = process.env.WPIG_CHROME_PATH || '/usr/bin/google-chrome';
const ARTIFACTS_DIR = path.resolve(process.cwd(), 'test-artifacts/p03-e');

const CUST_USER = process.env.WPIG_E2E_USER || '';
const CUST_PASS = process.env.WPIG_E2E_PASS || '';
const ADMIN_USER = process.env.WPIG_E2E_ADMIN_USER || '';
const ADMIN_PASS = process.env.WPIG_E2E_ADMIN_PASS || '';

if (!CUST_USER || !CUST_PASS || !ADMIN_USER || !ADMIN_PASS) {
	console.error('Missing WPIG_E2E_USER/WPIG_E2E_PASS/WPIG_E2E_ADMIN_USER/WPIG_E2E_ADMIN_PASS env vars.');
	process.exit(1);
}

fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

async function wpLogin(page, username, password) {
	await page.goto(`${BASE_URL}/wp-login.php`, { waitUntil: 'networkidle' });
	await page.fill('#user_login', username);
	await page.fill('#user_pass', password);
	await Promise.all([
		page.waitForNavigation({ waitUntil: 'networkidle' }),
		page.click('#wp-submit'),
	]);
	if (page.url().includes('wp-login.php')) {
		const err = await page.locator('#login_error').textContent().catch(() => 'unknown login error');
		throw new Error(`wpLogin failed for ${username}: ${err.trim()}`);
	}
}

async function run() {
	const browser = await chromium.launch({
		executablePath: CHROME_PATH,
		headless: true,
		args: ['--no-sandbox', '--disable-gpu'],
	});

	const consoleErrors = [];
	const networkFailures = [];
	const results = {};

	try {
		const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
		const page = await context.newPage();

		page.on('console', (msg) => {
			if (msg.type() === 'error') {
				consoleErrors.push(`${page.url()}: ${msg.text()}`);
			}
		});
		page.on('requestfailed', (req) => {
			networkFailures.push(`${req.method()} ${req.url()} -> ${req.failure()?.errorText || 'failed'}`);
		});

		// 1. Public home page check.
		await page.goto(`${BASE_URL}/`, { waitUntil: 'networkidle' });
		results.homeTitle = await page.title();
		await page.screenshot({ path: path.join(ARTIFACTS_DIR, '01-home.png') });

		// 2. Customer login.
		await wpLogin(page, CUST_USER, CUST_PASS);
		results.customerLoggedIn = !page.url().includes('wp-login.php');

		// 3. Shortcode page + assets + consent REST interaction.
		await page.goto(`${BASE_URL}/wpig-shortcode-test/`, { waitUntil: 'networkidle' });
		results.shortcodeWidgetVisible = await page.locator('.wpig-verification-widget').first().isVisible();
		results.assetsLoaded = await page.evaluate(() => {
			const hasJs = Array.from(document.scripts).some((s) => s.src.includes('wpig-verification.js'));
			const hasCss = Array.from(document.styleSheets).some((s) => (s.href || '').includes('wpig-verification.css'));
			return { hasJs, hasCss, hasConfig: typeof window.wpigVerificationData !== 'undefined' };
		});

		await page.locator('[data-wpig-consent-checkbox]').first().check();
		const [consentResp] = await Promise.all([
			page.waitForResponse((r) => r.url().includes('/wpig/v1/verification/consent') && r.request().method() === 'POST'),
			page.locator('[data-wpig-action="consent"]').first().click(),
		]);
		results.consentRestStatus = consentResp.status();
		await page.waitForTimeout(300);
		results.consentStatusText = await page.locator('[data-wpig-status]').first().textContent();
		await page.screenshot({ path: path.join(ARTIFACTS_DIR, '02-shortcode-consent.png') });

		// 4. Responsive viewports (375, 768, 1440).
		for (const [label, width, height, file] of [
			['mobile', 375, 812, '03-mobile-375.png'],
			['tablet', 768, 1024, '04-tablet-768.png'],
			['desktop', 1440, 900, '05-desktop-1440.png'],
		]) {
			await page.setViewportSize({ width, height });
			const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
			results[`${label}Overflow`] = overflow;
			await page.screenshot({ path: path.join(ARTIFACTS_DIR, file) });
		}
		await page.setViewportSize({ width: 1440, height: 900 });

		// 5. WooCommerce My Account navigation & endpoint.
		await page.goto(`${BASE_URL}/my-account/`, { waitUntil: 'networkidle' });
		const wcLink = page.locator('.woocommerce-MyAccount-navigation a', { hasText: 'Identity Verification' });
		results.wcMenuVisible = await wcLink.isVisible();
		if (results.wcMenuVisible) {
			const [navResp] = await Promise.all([
				page.waitForResponse((r) => r.url().includes('identity-verification') && r.request().method() === 'GET'),
				wcLink.click(),
			]);
			await page.waitForLoadState('networkidle');
			results.wcEndpointStatus = navResp.status();
			results.wcEndpointUrl = page.url();
			results.wcWidgetVisible = await page.locator('.wpig-verification-widget').first().isVisible();
		}
		await page.screenshot({ path: path.join(ARTIFACTS_DIR, '06-woocommerce-my-account.png') });

		// 6. Gutenberg Editor, WordPress User Profile & Frontend Block (as admin).
		const adminCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
		const adminPage = await adminCtx.newPage();
		await wpLogin(adminPage, ADMIN_USER, ADMIN_PASS);

		await adminPage.goto(`${BASE_URL}/wp-admin/profile.php`, { waitUntil: 'networkidle' });
		results.profileWidgetVisible = await adminPage.locator('.wpig-verification-widget').first().isVisible();
		await adminPage.screenshot({ path: path.join(ARTIFACTS_DIR, '07-wp-profile.png') });

		await adminPage.goto(`${BASE_URL}/wp-admin/post-new.php?post_type=page`, { waitUntil: 'domcontentloaded' });
		await adminPage.waitForFunction(() => Boolean(window.wp && window.wp.blocks), { timeout: 20000 });
		await adminPage.waitForTimeout(1000);
		results.gutenbergBlockRegistered = await adminPage.evaluate(() => {
			if (!window.wp || !window.wp.blocks) return false;
			return window.wp.blocks.getBlockTypes().some((b) => b.name === 'wp-identity-guard/verification');
		});
		await adminPage.screenshot({ path: path.join(ARTIFACTS_DIR, '08-gutenberg-editor.png') });
		await adminPage.goto(`${BASE_URL}/wpig-block-test/`, { waitUntil: 'networkidle' });
		results.gutenbergFrontendVisible = await adminPage.locator('.wpig-verification-widget').first().isVisible();
		await adminPage.screenshot({ path: path.join(ARTIFACTS_DIR, '09-gutenberg-frontend.png') });
		await adminCtx.close();

		await context.close();
	} finally {
		await browser.close();
	}

	console.log(JSON.stringify({ results, consoleErrors, networkFailures }, null, 2));
	if (consoleErrors.length > 0 || networkFailures.length > 0) {
		process.exitCode = 1;
	}
}

run().catch((err) => {
	console.error(err);
	process.exit(1);
});
