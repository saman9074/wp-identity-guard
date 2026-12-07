(function () {
	'use strict';

	if (typeof window.wpigVerificationData === 'undefined') {
		return;
	}

	var config = window.wpigVerificationData;

	function apiFetch(path, method, body) {
		var options = {
			method: method || 'GET',
			credentials: 'same-origin',
			headers: {
				'X-WP-Nonce': config.nonce,
				'Content-Type': 'application/json'
			}
		};
		if (body && method !== 'GET') {
			options.body = JSON.stringify(body);
		}
		return window.fetch(config.restRoot + path, options).then(function (res) {
			return res.json().then(function (data) {
				if (!res.ok) {
					var err = new Error((data && data.message) || config.i18n.genericError);
					err.code = data && data.code ? data.code : 'wpig_error';
					throw err;
				}
				return data;
			});
		});
	}

	function setStatus(el, message, type) {
		el.textContent = message;
		el.className = 'wpig-verification-widget__status';
		if (type === 'error') {
			el.className += ' wpig-verification-widget__status--error';
		} else if (type === 'success') {
			el.className += ' wpig-verification-widget__status--success';
		}
	}

	function initWidget(root) {
		if (root.dataset.wpigInitialized === '1') {
			return;
		}
		root.dataset.wpigInitialized = '1';

		var statusEl = root.querySelector('[data-wpig-status]');
		var consentBtn = root.querySelector('[data-wpig-action="consent"]');
		var consentBox = root.querySelector('[data-wpig-consent-checkbox]');
		var reqOtpBtn = root.querySelector('[data-wpig-action="request-otp"]');
		var verifyOtpBtn = root.querySelector('[data-wpig-action="verify-otp"]');
		var verifyIdBtn = root.querySelector('[data-wpig-action="verify-identity"]');
		var otpInput = root.querySelector('[data-wpig-input="otp"]');
		var ncInput = root.querySelector('[data-wpig-input="national-code"]');
		var mobileInput = root.querySelector('[data-wpig-input="mobile"]');
		var challengeId = 0;

		if (statusEl) {
			apiFetch('/me/verification-status', 'GET')
				.then(function (data) {
					if (data && data.milestone === 'IDENTITY_BOUND') {
						setStatus(statusEl, config.i18n.identityBound, 'success');
						if (consentBtn) consentBtn.disabled = true;
						if (reqOtpBtn) reqOtpBtn.disabled = true;
						if (verifyOtpBtn) verifyOtpBtn.disabled = true;
						if (verifyIdBtn) verifyIdBtn.disabled = true;
					} else if (data && data.milestone === 'MOBILE_VERIFIED') {
						setStatus(statusEl, config.i18n.otpVerified, 'success');
					}
				})
				.catch(function () {
					// Preserve server-rendered fallback status on transient error.
				});
		}

		if (consentBtn && consentBox) {
			consentBtn.addEventListener('click', function () {
				if (!consentBox.checked) {
					setStatus(statusEl, config.i18n.consentRequired, 'error');
					return;
				}
				consentBtn.disabled = true;
				apiFetch('/verification/consent', 'POST', { policy_version: '1.0' })
					.then(function () {
						setStatus(statusEl, config.i18n.consentRecorded, 'success');
					})
					.catch(function (err) {
						setStatus(statusEl, err.message, 'error');
					})
					.finally(function () {
						consentBtn.disabled = false;
					});
			});
		}

		if (reqOtpBtn) {
			reqOtpBtn.addEventListener('click', function () {
				reqOtpBtn.disabled = true;
				apiFetch('/verification/mobile/request-otp', 'POST', {})
					.then(function (data) {
						challengeId = data.challenge_id || 0;
						setStatus(statusEl, config.i18n.otpSent, 'success');
					})
					.catch(function (err) {
						setStatus(statusEl, err.message, 'error');
					})
					.finally(function () {
						reqOtpBtn.disabled = false;
					});
			});
		}

		if (verifyOtpBtn && otpInput) {
			verifyOtpBtn.addEventListener('click', function () {
				var code = otpInput.value.trim();
				verifyOtpBtn.disabled = true;
				apiFetch('/verification/mobile/verify-otp', 'POST', {
					challenge_id: challengeId,
					otp_code: code
				})
					.then(function () {
						otpInput.value = '';
						setStatus(statusEl, config.i18n.otpVerified, 'success');
					})
					.catch(function (err) {
						setStatus(statusEl, err.message, 'error');
					})
					.finally(function () {
						verifyOtpBtn.disabled = false;
					});
			});
		}

		if (verifyIdBtn && ncInput && mobileInput) {
			verifyIdBtn.addEventListener('click', function () {
				var nc = ncInput.value.trim();
				var mob = mobileInput.value.trim();
				verifyIdBtn.disabled = true;
				apiFetch('/verification/identity/verify', 'POST', {
					national_code: nc,
					mobile: mob,
					bind_immediately: true
				})
					.then(function () {
						ncInput.value = '';
						mobileInput.value = '';
						setStatus(statusEl, config.i18n.identityBound, 'success');
					})
					.catch(function (err) {
						setStatus(statusEl, err.message, 'error');
					})
					.finally(function () {
						verifyIdBtn.disabled = false;
					});
			});
		}
	}

	function bootAll() {
		var widgets = document.querySelectorAll('.wpig-verification-widget');
		for (var i = 0; i < widgets.length; i++) {
			initWidget(widgets[i]);
		}
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', bootAll);
	} else {
		bootAll();
	}
})();
