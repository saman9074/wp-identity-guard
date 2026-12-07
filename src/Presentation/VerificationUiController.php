<?php
/**
 * User-facing verification UI controller: WordPress profile, shortcode, and Gutenberg block (Phase P03-C).
 *
 * @package WPIG\Presentation
 */

declare(strict_types=1);

namespace WPIG\Presentation;

/**
 * Renders the accessible, WordPress-native verification UI via:
 * - Shortcode `[wp_identity_guard]`
 * - Gutenberg block `wp-identity-guard/verification`
 * - WordPress User Profile (`show_user_profile` / `edit_user_profile`)
 */
final class VerificationUiController {

	public const SHORTCODE_TAG = 'wp_identity_guard';
	public const BLOCK_NAME    = 'wp-identity-guard/verification';
	public const ASSET_HANDLE  = 'wpig-verification';

	/**
	 * Instance counter for unique HTML element IDs across multiple widgets on one page.
	 *
	 * @var int
	 */
	private static int $instance_counter = 0;

	/**
	 * Base plugin URL for local asset enqueueing.
	 *
	 * @var string
	 */
	private string $plugin_url;

	/**
	 * Plugin version for cache-busting.
	 *
	 * @var string
	 */
	private string $version;

	/**
	 * Construct the presentation controller.
	 *
	 * @param string $plugin_url Base plugin URL (trailing slash optional).
	 * @param string $version    Plugin version string.
	 */
	public function __construct( string $plugin_url = '', string $version = '0.3.0-alpha.1' ) {
		$this->plugin_url = rtrim( $plugin_url, '/' );
		$this->version    = $version;
	}

	/**
	 * Register WordPress hooks for shortcode, Gutenberg block, assets, and user profile.
	 */
	public function register_hooks(): void {
		if ( function_exists( 'add_shortcode' ) ) {
			add_shortcode( self::SHORTCODE_TAG, array( $this, 'render_shortcode' ) );
		}

		if ( function_exists( 'add_action' ) ) {
			add_action( 'init', array( $this, 'register_block' ) );
			add_action( 'enqueue_block_editor_assets', array( $this, 'enqueue_block_editor_assets' ) );
			add_action( 'wp_enqueue_scripts', array( $this, 'register_assets' ) );
			add_action( 'admin_enqueue_scripts', array( $this, 'register_assets' ) );
			add_action( 'show_user_profile', array( $this, 'render_profile_section' ) );
			add_action( 'edit_user_profile', array( $this, 'render_profile_section' ) );
		}
	}

	/**
	 * Register frontend CSS and JS assets locally (without external CDNs).
	 */
	public function register_assets(): void {
		if ( ! function_exists( 'wp_register_style' ) || ! function_exists( 'wp_register_script' ) ) {
			return;
		}

		$base = '' !== $this->plugin_url
			? $this->plugin_url
			: ( function_exists( 'plugins_url' ) ? rtrim( (string) plugins_url( '', WPIG_PLUGIN_FILE ), '/' ) : '' );

		wp_register_style(
			self::ASSET_HANDLE,
			$base . '/assets/css/wpig-verification.css',
			array(),
			$this->version
		);

		wp_register_script(
			self::ASSET_HANDLE,
			$base . '/assets/js/wpig-verification.js',
			array(),
			$this->version,
			true
		);

		if ( function_exists( 'wp_localize_script' ) ) {
			wp_localize_script(
				self::ASSET_HANDLE,
				'wpigVerificationData',
				array(
					'restRoot' => function_exists( 'rest_url' ) ? esc_url_raw( rest_url( 'wpig/v1' ) ) : '/wp-json/wpig/v1',
					'nonce'    => function_exists( 'wp_create_nonce' ) ? wp_create_nonce( 'wp_rest' ) : '',
					'i18n'     => array(
						'genericError'    => $this->t( 'An error occurred. Please try again.' ),
						'consentRequired' => $this->t( 'Please confirm your consent before proceeding.' ),
						'consentRecorded' => $this->t( 'Consent recorded. You may now request a verification code.' ),
						'otpSent'         => $this->t( 'Verification code sent. Please enter it below.' ),
						'otpVerified'     => $this->t( 'Mobile number verified. You may now verify your identity.' ),
						'identityBound'   => $this->t( 'Identity verification completed and bound.' ),
					),
				)
			);
		}
	}

	/**
	 * Enqueue block editor registration script for Gutenberg Block Inserter discovery.
	 */
	public function enqueue_block_editor_assets(): void {
		if ( ! function_exists( 'wp_enqueue_script' ) ) {
			return;
		}

		$base = '' !== $this->plugin_url
			? $this->plugin_url
			: ( function_exists( 'plugins_url' ) ? rtrim( (string) plugins_url( '', WPIG_PLUGIN_FILE ), '/' ) : '' );

		wp_enqueue_script(
			self::ASSET_HANDLE . '-block-editor',
			$base . '/assets/js/wpig-block-editor.js',
			array( 'wp-blocks', 'wp-element' ),
			$this->version,
			true
		);
	}

	/**
	 * Register the native server-rendered Gutenberg block `wp-identity-guard/verification`.
	 */
	public function register_block(): void {
		if ( ! function_exists( 'register_block_type' ) ) {
			return;
		}

		register_block_type(
			self::BLOCK_NAME,
			array(
				'api_version'     => '2',
				'title'           => $this->t( 'Identity Verification' ),
				'description'     => $this->t( 'Displays the WP Identity Guard self-service verification workflow.' ),
				'category'        => 'widgets',
				'render_callback' => array( $this, 'render_block' ),
				'attributes'      => array(
					'title' => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);
	}

	/**
	 * Render the `[wp_identity_guard]` shortcode.
	 *
	 * @param array<string, mixed>|string $atts Shortcode attributes.
	 */
	public function render_shortcode( array|string $atts = array() ): string {
		$attrs = is_array( $atts ) ? $atts : array();
		$title = isset( $attrs['title'] ) && is_string( $attrs['title'] ) ? $attrs['title'] : '';
		return $this->render_widget( $title );
	}

	/**
	 * Render the `wp-identity-guard/verification` Gutenberg block.
	 *
	 * @param array<string, mixed> $attributes Block attributes.
	 */
	public function render_block( array $attributes = array() ): string {
		$title = isset( $attributes['title'] ) && is_string( $attributes['title'] ) ? $attributes['title'] : '';
		return $this->render_widget( $title );
	}

	/**
	 * Render the verification section on the WordPress user profile screen.
	 *
	 * @param \WP_User $user Profile user object.
	 */
	public function render_profile_section( \WP_User $user ): void {
		$current_user_id = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		$is_own_profile  = $current_user_id > 0 && (int) $user->ID === $current_user_id;

		echo '<h2>' . esc_html( $this->t( 'Identity Verification' ) ) . '</h2>';
		if ( $is_own_profile ) {
			echo $this->render_widget( $this->t( 'Self-Service Verification' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside render_widget().
			return;
		}

		echo '<p>' . esc_html( $this->t( 'Verification is self-service only. Administrators cannot impersonate another user\'s verification session.' ) ) . '</p>';
	}

	/**
	 * Render the accessible verification widget HTML.
	 *
	 * @param string $title Optional heading text.
	 */
	public function render_widget( string $title = '' ): string {
		$this->enqueue_assets();

		++self::$instance_counter;
		$uid     = self::$instance_counter;
		$is_rtl  = function_exists( 'is_rtl' ) && is_rtl();
		$dir     = $is_rtl ? 'rtl' : 'ltr';
		$heading = '' !== trim( $title ) ? $title : $this->t( 'Identity Verification' );

		$is_logged_in = function_exists( 'is_user_logged_in' ) && is_user_logged_in();

		ob_start();
		?>
		<div class="wpig-verification-widget" id="wpig-widget-<?php echo esc_attr( (string) $uid ); ?>" dir="<?php echo esc_attr( $dir ); ?>">
			<h3 class="wpig-verification-widget__title"><?php echo esc_html( $heading ); ?></h3>
			<?php if ( ! $is_logged_in ) : ?>
				<div class="wpig-verification-widget__status" role="status" aria-live="polite">
					<?php echo esc_html( $this->t( 'Please log in to verify your identity.' ) ); ?>
				</div>
			<?php else : ?>
				<div class="wpig-verification-widget__status" data-wpig-status role="status" aria-live="polite">
					<?php echo esc_html( $this->t( 'Follow the steps below to complete verification.' ) ); ?>
				</div>

				<div class="wpig-verification-widget__step">
					<label for="wpig-consent-<?php echo esc_attr( (string) $uid ); ?>">
						<input type="checkbox" id="wpig-consent-<?php echo esc_attr( (string) $uid ); ?>" data-wpig-consent-checkbox />
						<?php echo esc_html( $this->t( 'I consent to processing my mobile number and national code for identity verification.' ) ); ?>
					</label>
					<div class="wpig-verification-widget__field">
						<button type="button" class="wpig-verification-widget__button" data-wpig-action="consent">
							<?php echo esc_html( $this->t( 'Confirm Consent' ) ); ?>
						</button>
					</div>
				</div>

				<div class="wpig-verification-widget__step">
					<div class="wpig-verification-widget__field">
						<button type="button" class="wpig-verification-widget__button" data-wpig-action="request-otp">
							<?php echo esc_html( $this->t( 'Send Verification Code (OTP)' ) ); ?>
						</button>
					</div>
					<div class="wpig-verification-widget__field">
						<label for="wpig-otp-<?php echo esc_attr( (string) $uid ); ?>"><?php echo esc_html( $this->t( 'Verification Code' ) ); ?></label>
						<input type="text" id="wpig-otp-<?php echo esc_attr( (string) $uid ); ?>" inputmode="numeric" autocomplete="one-time-code" data-wpig-input="otp" />
					</div>
					<button type="button" class="wpig-verification-widget__button" data-wpig-action="verify-otp">
						<?php echo esc_html( $this->t( 'Verify Code' ) ); ?>
					</button>
				</div>

				<div class="wpig-verification-widget__step">
					<div class="wpig-verification-widget__field">
						<label for="wpig-nc-<?php echo esc_attr( (string) $uid ); ?>"><?php echo esc_html( $this->t( 'National Code' ) ); ?></label>
						<input type="text" id="wpig-nc-<?php echo esc_attr( (string) $uid ); ?>" inputmode="numeric" autocomplete="off" data-wpig-input="national-code" />
					</div>
					<div class="wpig-verification-widget__field">
						<label for="wpig-mob-<?php echo esc_attr( (string) $uid ); ?>"><?php echo esc_html( $this->t( 'Mobile Number' ) ); ?></label>
						<input type="tel" id="wpig-mob-<?php echo esc_attr( (string) $uid ); ?>" autocomplete="tel" data-wpig-input="mobile" />
					</div>
					<button type="button" class="wpig-verification-widget__button" data-wpig-action="verify-identity">
						<?php echo esc_html( $this->t( 'Verify Identity' ) ); ?>
					</button>
				</div>
			<?php endif; ?>
		</div>
		<?php
		return (string) ob_get_clean();
	}

	/**
	 * Enqueue registered assets when a widget is rendered.
	 */
	private function enqueue_assets(): void {
		$this->register_assets();
		if ( function_exists( 'wp_enqueue_style' ) ) {
			wp_enqueue_style( self::ASSET_HANDLE );
		}
		if ( function_exists( 'wp_enqueue_script' ) ) {
			wp_enqueue_script( self::ASSET_HANDLE );
		}
	}

	/**
	 * Translate a string using the `wp-identity-guard` text domain.
	 *
	 * @param string $text Source string.
	 */
	private function t( string $text ): string {
		if ( function_exists( '__' ) ) {
			return (string) __( $text, 'wp-identity-guard' ); // phpcs:ignore WordPress.WP.I18n.NonSingularStringLiteralText
		}
		return $text;
	}
}
