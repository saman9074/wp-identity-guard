(function (wp) {
	'use strict';

	if (!wp || !wp.blocks || !wp.element) {
		return;
	}

	var el = wp.element.createElement;

	wp.blocks.registerBlockType('wp-identity-guard/verification', {
		apiVersion: 2,
		title: 'Identity Verification',
		description: 'Displays the WP Identity Guard self-service verification workflow.',
		icon: 'shield',
		category: 'widgets',
		attributes: {
			title: {
				type: 'string',
				default: ''
			}
		},
		edit: function (props) {
			return el(
				'div',
				{ className: 'wpig-verification-block-placeholder', style: { padding: '16px', border: '1px dashed #2271b1', background: '#f0f6fc' } },
				el('strong', null, 'WP Identity Guard — Identity Verification'),
				el('p', { style: { margin: '6px 0 0' } }, 'Self-service verification workflow (rendered dynamically on the frontend for authenticated users).')
			);
		},
		save: function () {
			return null;
		}
	});
})(window.wp);
