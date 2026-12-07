import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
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

const SYNTH_NC = '049' + '9370899';
const SYNTH_MOBILE = '0912' + '3456789';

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
		throw new Error(`wpLogin failed for ${username}`);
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

		// A. Login and open shortcode page.
		await wpLogin(page, CUST_USER, CUST_PASS);
		await page.goto(`${BASE_URL}/wpig-shortcode-test/`, { waitUntil: 'networkidle' });
		results.consentInitiallyUnchecked = !(await page.locator('[data-wpig-consent-checkbox]').first().isChecked());

		// B. Consent.
		await page.locator('[data-wpig-consent-checkbox]').first().check();
		const [consentResp] = await Promise.all([
			page.waitForResponse((r) => r.url().includes('/wpig/v1/verification/consent') && r.request().method() === 'POST'),
			page.locator('[data-wpig-action="consent"]').first().click(),
		]);
		results.consentStatus = consentResp.status();
		await page.waitForTimeout(200);

		// C. Request OTP.
		const [otpReqResp] = await Promise.all([
			page.waitForResponse((r) => r.url().includes('/wpig/v1/verification/mobile/request-otp') && r.request().method() === 'POST'),
			page.locator('[data-wpig-action="request-otp"]').first().click(),
		]);
		results.otpRequestStatus = otpReqResp.status();
		const otpReqBody = await otpReqResp.json();
		results.otpLeakedInResponse = Object.prototype.hasOwnProperty.call(otpReqBody, 'otp_code');

		// Retrieve synthetic OTP from isolated Docker test harness (never exposed to browser).
		const synthOtp = execSync('docker exec wpig-dev-wordpress-1 cat /tmp/wpig-e2e-last-otp.txt').toString('utf8').trim();

		// D. Verify OTP.
		await page.locator('[data-wpig-input="otp"]').first().fill(synthOtp);
		const [otpVerifyResp] = await Promise.all([
			page.waitForResponse((r) => r.url().includes('/wpig/v1/verification/mobile/verify-otp') && r.request().method() === 'POST'),
			page.locator('[data-wpig-action="verify-otp"]').first().click(),
		]);
		results.otpVerifyStatus = otpVerifyResp.status();
		const otpVerifyJson = await otpVerifyResp.json();
		results.otpVerified = Boolean(otpVerifyJson.verified);
		await page.waitForTimeout(200);
		results.otpInputCleared = (await page.locator('[data-wpig-input="otp"]').first().inputValue()) === '';

		// D2. Verify OTP replay fails closed.
		await page.locator('[data-wpig-input="otp"]').first().fill(synthOtp);
		const [otpReplayResp] = await Promise.all([
			page.waitForResponse((r) => r.url().includes('/wpig/v1/verification/mobile/verify-otp') && r.request().method() === 'POST'),
			page.locator('[data-wpig-action="verify-otp"]').first().click(),
		]);
		results.otpReplayRejectedStatus = otpReplayResp.status();
		await page.locator('[data-wpig-input="otp"]').first().fill('');

		// E & F. Shahkar verification + Evidence-backed Identity Binding.
		await page.locator('[data-wpig-input="national-code"]').first().fill(SYNTH_NC);
		await page.locator('[data-wpig-input="mobile"]').first().fill(SYNTH_MOBILE);
		const [idVerifyResp] = await Promise.all([
			page.waitForResponse((r) => r.url().includes('/wpig/v1/verification/identity/verify') && r.request().method() === 'POST'),
			page.locator('[data-wpig-action="verify-identity"]').first().click(),
		]);
		results.shahkarBindStatus = idVerifyResp.status();
		const idVerifyJson = await idVerifyResp.json();
		results.finalMilestone = idVerifyJson.milestone;
		await page.waitForTimeout(200);
		results.ncInputCleared = (await page.locator('[data-wpig-input="national-code"]').first().inputValue()) === '';
		await page.screenshot({ path: path.join(ARTIFACTS_DIR, '10-e2e-bound.png') });

		// G. Refresh page and confirm server-authoritative IDENTITY_BOUND state persists.
		await page.reload({ waitUntil: 'networkidle' });
		await page.waitForTimeout(400);
		results.refreshedStatusText = (await page.locator('[data-wpig-status]').first().textContent()).trim();
		results.refreshedBindButtonDisabled = await page.locator('[data-wpig-action="verify-identity"]').first().isDisabled();
		await page.screenshot({ path: path.join(ARTIFACTS_DIR, '11-e2e-refreshed-bound.png') });

		// H. Gutenberg Editor: insert block, save, reload editor, verify valid block.
		const adminCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
		const adminPage = await adminCtx.newPage();
		await wpLogin(adminPage, ADMIN_USER, ADMIN_PASS);
		await adminPage.goto(`${BASE_URL}/wp-admin/post-new.php?post_type=page`, { waitUntil: 'domcontentloaded' });
		await adminPage.waitForFunction(() => Boolean(window.wp && window.wp.blocks && window.wp.data), { timeout: 20000 });
		await adminPage.waitForTimeout(1000);

		const savedUrl = await adminPage.evaluate(async () => {
			const block = window.wp.blocks.createBlock('wp-identity-guard/verification', { title: 'E2E Block' });
			window.wp.data.dispatch('core/editor').editPost({ title: 'WPIG E2E Gutenberg Saved' });
			window.wp.data.dispatch('core/block-editor').insertBlock(block);
			await window.wp.data.dispatch('core/editor').savePost();
			return window.location.href;
		});
		await adminPage.waitForTimeout(1200);
		const editorReloadUrl = await adminPage.evaluate(() => window.location.href);
		await adminPage.goto(editorReloadUrl, { waitUntil: 'domcontentloaded' });
		await adminPage.waitForFunction(() => Boolean(window.wp && window.wp.data && window.wp.data.select('core/block-editor').getBlocks().length > 0), { timeout: 20000 });
		results.gutenbergSavedAndReloadedValid = await adminPage.evaluate(() => {
			const blocks = window.wp.data.select('core/block-editor').getBlocks();
			return blocks.some((b) => b.name === 'wp-identity-guard/verification' && b.isValid === true);
		});
		await adminPage.screenshot({ path: path.join(ARTIFACTS_DIR, '12-e2e-gutenberg-saved.png') });
		await adminCtx.close();

		await context.close();
	} finally {
		await browser.close();
	}

	console.log(JSON.stringify({ results, consoleErrors, networkFailures }, null, 2));
}

run().catch((err) => {
	console.error(err);
	process.exit(1);
});
