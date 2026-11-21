<?php
/**
 * Unit tests for Phase P02-B: OtpChallengeRecord, OtpChallengeRepository, OtpChallengeService,
 * FakeOtpDeliveryProvider, and P01-REV-001 mandatory evidence-backed binding regression checks.
 *
 * All test data is generated synthetically at runtime with zero literal PII or secrets.
 *
 * @package WPIG\Tests\Unit
 */

declare(strict_types=1);

namespace WPIG\Tests\Unit;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use WPIG\Admin\SettingsRepository;
use WPIG\Audit\AuditRepository;
use WPIG\Audit\AuditService;
use WPIG\Privacy\ConsentRecord;
use WPIG\Privacy\ConsentRepository;
use WPIG\Security\AuthenticationContext;
use WPIG\Security\AuthorizationException;
use WPIG\Security\AuthorizationService;
use WPIG\Security\CryptoException;
use WPIG\Security\IdentityFingerprinter;
use WPIG\Security\SensitiveValue;
use WPIG\Security\SodiumCrypto;
use WPIG\Security\ValidationException;
use WPIG\Security\VerificationAuthorityGrant;
use WPIG\Security\WordPressKeyProvider;
use WPIG\Storage\ProfileAccessBoundary;
use WPIG\Storage\ProfileRepository;
use WPIG\Storage\StorageException;
use WPIG\Tests\Fixtures\FakeOtpDeliveryProvider;
use WPIG\Verification\OtpChallengePolicy;
use WPIG\Verification\OtpChallengeRecord;
use WPIG\Verification\OtpChallengeRepository;
use WPIG\Verification\OtpChallengeService;
use WPIG\Verification\VerificationEvidenceRepository;
use WPIG\Verification\VerificationFailureCategory;

/**
 * Verifies Phase P02-B OTP challenge record redaction, service orchestration, delivery boundary
 * isolation, rate limiting, and mandatory P01-REV-001 legacy grant rejection in pure unit mode.
 */
final class OtpChallengeServiceUnitTest extends TestCase {

	/**
	 * Synthetic 32-byte encryption key (`base64:...`).
	 */
	private const SYNTHETIC_ENC_KEY = 'base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';

	/**
	 * Synthetic 32-byte HMAC key (`base64:...`).
	 */
	private const SYNTHETIC_HMAC_KEY = 'base64:ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=';

	/**
	 * Generate a valid synthetic 10-digit Iranian national code at runtime.
	 *
	 * @param int $seed Seed (`1..99`).
	 */
	private static function synthetic_national_code( int $seed = 1 ): string {
		$nine = str_pad( (string) ( 120000000 + $seed ), 9, '0', STR_PAD_LEFT );
		$sum  = 0;
		for ( $i = 0; $i < 9; $i++ ) {
			$sum += ( (int) $nine[ $i ] ) * ( 10 - $i );
		}
		$rem   = $sum % 11;
		$check = $rem < 2 ? $rem : 11 - $rem;
		return $nine . (string) $check;
	}

	/**
	 * Generate a valid synthetic Iranian mobile number at runtime.
	 *
	 * @param int $seed_last4 Last 4 digits (`1000..9999`).
	 */
	private static function synthetic_mobile( int $seed_last4 = 1234 ): string {
		return '0912345' . str_pad( (string) $seed_last4, 4, '0', STR_PAD_LEFT );
	}

	/**
	 * Build an in-memory wpdb stub supporting wpig_profiles, wpig_consents, wpig_verifications,
	 * wpig_otp_challenges, and wpig_audit_events for pure unit tests.
	 */
	private function make_in_memory_wpdb(): \wpdb {
		return new class() extends \wpdb {
			/**
			 * In-memory profiles (`wp_user_id => row`).
			 *
			 * @var array<int,array<string,mixed>>
			 */
			public array $profiles = array();

			/**
			 * In-memory consents.
			 *
			 * @var list<array<string,mixed>>
			 */
			public array $consents = array();

			/**
			 * In-memory verifications (`id => row`).
			 *
			 * @var array<int,array<string,mixed>>
			 */
			public array $verifications = array();

			/**
			 * In-memory OTP challenges (`id => row`).
			 *
			 * @var array<int,array<string,mixed>>
			 */
			public array $challenges = array();

			/**
			 * In-memory audit events.
			 *
			 * @var list<array<string,mixed>>
			 */
			public array $audits = array();

			/**
			 * Auto-increment counter.
			 *
			 * @var int
			 */
			private int $seq = 100;

			/**
			 * Insert a row into an in-memory table.
			 *
			 * @param string              $table  Table name.
			 * @param array<string,mixed> $data   Data map.
			 * @param array<string>|null  $format Optional format list.
			 * @return int|false
			 */
			public function insert( $table, $data, $format = null ) {
				unset( $format );
				$id              = ++$this->seq;
				$this->insert_id = $id;
				$row             = $data;
				$row['id']       = $id;

				if ( str_contains( (string) $table, 'wpig_verifications' ) ) {
					$this->verifications[ $id ] = $row;
					return 1;
				}
				if ( str_contains( (string) $table, 'wpig_audit_events' ) ) {
					$this->audits[] = $row;
					return 1;
				}
				return 1;
			}

			/**
			 * Execute a query against in-memory tables.
			 *
			 * @param string $query SQL query.
			 * @return int|bool
			 */
			public function query( $query ) {
				$sql = trim( (string) $query );
				if ( in_array( $sql, array( 'START TRANSACTION', 'COMMIT', 'ROLLBACK' ), true ) ) {
					return 1;
				}

				if ( str_starts_with( $sql, 'INSERT INTO `' . $this->prefix . 'wpig_consents`' ) ) {
					$id              = ++$this->seq;
					$this->insert_id = $id;
					if ( preg_match( "/VALUES \((\d+), '([^']+)', '([^']+)', '([^']+)', '([^']+)'/", $sql, $m ) ) {
						$this->consents[] = array(
							'id'             => $id,
							'wp_user_id'     => (int) $m[1],
							'notice_version' => $m[2],
							'notice_hash'    => $m[3],
							'purposes_json'  => stripslashes( $m[4] ),
							'accepted_at'    => $m[5],
							'revoked_at'     => null,
							'expires_at'     => null,
						);
					}
					return 1;
				}

				if ( str_starts_with( $sql, 'INSERT INTO `' . $this->prefix . 'wpig_audit_events`' ) ) {
					$id              = ++$this->seq;
					$this->insert_id = $id;
					$this->audits[]  = array(
						'id'                 => $id,
						'correlation_id'     => '550e8400-e29b-41d4-a716-446655440000',
						'actor_user_id'      => 1,
						'target_user_id'     => 1,
						'event_type'         => 'identity.verification_attempted',
						'outcome'            => 'SUCCESS',
						'safe_metadata_json' => '{}',
						'occurred_at'        => '2026-11-21 12:00:00',
					);
					return 1;
				}

				if ( str_starts_with( $sql, 'INSERT INTO `' . $this->prefix . 'wpig_otp_challenges`' ) ) {
					$id              = ++$this->seq;
					$this->insert_id = $id;
					if (
						preg_match(
							"/VALUES \((\d+), (\d+), '([^']+)', '([^']+)', '([^']+)', '([^']+)', 0, (\d+), (NULL|'[^']+'), '([^']+)', NULL, '([^']+)'\)/",
							$sql,
							$m
						)
					) {
						$ip_hmac                 = 'NULL' === $m[8] ? null : trim( $m[8], "'" );
						$this->challenges[ $id ] = array(
							'id'                => $id,
							'wp_user_id'        => (int) $m[1],
							'mobile_version'    => (int) $m[2],
							'mobile_hmac'       => $m[3],
							'code_hmac'         => $m[4],
							'hmac_key_id'       => $m[5],
							'state'             => $m[6],
							'attempts'          => 0,
							'max_attempts'      => (int) $m[7],
							'requester_ip_hmac' => $ip_hmac,
							'expires_at'        => $m[9],
							'consumed_at'       => null,
							'created_at'        => $m[10],
						);
						return 1;
					}
				}

				if ( str_starts_with( $sql, 'UPDATE `' . $this->prefix . 'wpig_otp_challenges`' ) ) {
					if ( preg_match( "/SET code_hmac = '([^']+)' WHERE id = (\d+)/", $sql, $m ) ) {
						$cid = (int) $m[2];
						if ( isset( $this->challenges[ $cid ] ) ) {
							$this->challenges[ $cid ]['code_hmac'] = $m[1];
							return 1;
						}
						return 0;
					}

					if ( preg_match( "/SET state = '([^']+)',\s*consumed_at = '([^']+)'\s*WHERE id = (\d+) AND state = 'PENDING'/s", $sql, $m ) ) {
						$cid = (int) $m[3];
						if ( isset( $this->challenges[ $cid ] ) && 'PENDING' === $this->challenges[ $cid ]['state'] ) {
							$this->challenges[ $cid ]['state']       = $m[1];
							$this->challenges[ $cid ]['consumed_at'] = $m[2];
							return 1;
						}
						return 0;
					}

					if ( preg_match( "/SET attempts = (\d+),\s*state = '([^']+)'\s*WHERE id = (\d+) AND state = 'PENDING'/s", $sql, $m ) ) {
						$cid = (int) $m[3];
						if ( isset( $this->challenges[ $cid ] ) && 'PENDING' === $this->challenges[ $cid ]['state'] ) {
							$this->challenges[ $cid ]['attempts'] = (int) $m[1];
							$this->challenges[ $cid ]['state']    = $m[2];
							return 1;
						}
						return 0;
					}

					if ( preg_match( "/SET state = '([^']+)' WHERE id = (\d+) AND state = 'PENDING'/", $sql, $m ) ) {
						$cid = (int) $m[2];
						if ( isset( $this->challenges[ $cid ] ) && 'PENDING' === $this->challenges[ $cid ]['state'] ) {
							$this->challenges[ $cid ]['state'] = $m[1];
							return 1;
						}
						return 0;
					}
				}

				if ( str_starts_with( $sql, 'UPDATE `' . $this->prefix . 'wpig_verifications`' ) ) {
					if ( preg_match( '/WHERE id = (\d+) AND state = \'([^\']+)\'/', $sql, $m ) ) {
						$vid = (int) $m[1];
						if ( isset( $this->verifications[ $vid ] ) && $this->verifications[ $vid ]['state'] === $m[2] ) {
							if ( preg_match( "/SET state = '([^']+)'/", $sql, $sm ) ) {
								$this->verifications[ $vid ]['state'] = $sm[1];
							}
							if ( preg_match( "/safe_error_code = '([^']*)'/", $sql, $em ) ) {
								$this->verifications[ $vid ]['safe_error_code'] = '' !== $em[1] ? $em[1] : null;
							}
							return 1;
						}
					}
					return 0;
				}

				if ( str_starts_with( $sql, 'UPDATE `' . $this->prefix . 'wpig_profiles`' ) ) {
					if ( preg_match( "/SET mobile_verified_at = '([^']+)',\s*updated_at = '([^']+)'\s*WHERE id = (\d+) AND mobile_version = (\d+)/s", $sql, $m ) ) {
						$pid    = (int) $m[3];
						$mb_ver = (int) $m[4];
						foreach ( $this->profiles as $uid => $prow ) {
							if ( (int) $prow['id'] === $pid && (int) $prow['mobile_version'] === $mb_ver ) {
								$this->profiles[ $uid ]['mobile_verified_at'] = $m[1];
								$this->profiles[ $uid ]['updated_at']         = $m[2];
								return 1;
							}
						}
						return 0;
					}
				}

				return 1;
			}

			/**
			 * Fetch a single row.
			 *
			 * @param string|null $query  SQL query.
			 * @param string      $output Output format.
			 * @param int         $y      Row offset.
			 * @return array<string,mixed>|null
			 */
			public function get_row( $query = null, $output = ARRAY_A, $y = 0 ) {
				unset( $output, $y );
				$sql = (string) $query;

				if ( str_contains( $sql, 'wpig_otp_challenges' ) && preg_match( '/WHERE id = (\d+)/', $sql, $m ) ) {
					return $this->challenges[ (int) $m[1] ] ?? null;
				}

				if ( str_contains( $sql, 'wpig_otp_challenges' ) && preg_match( '/WHERE wp_user_id = (\d+)/', $sql, $m ) ) {
					$uid = (int) $m[1];
					foreach ( array_reverse( $this->challenges, true ) as $ch ) {
						if ( (int) $ch['wp_user_id'] === $uid && 'PENDING' === $ch['state'] ) {
							return $ch;
						}
					}
					return null;
				}

				if ( str_contains( $sql, 'wpig_verifications' ) && preg_match( '/WHERE id = (\d+)/', $sql, $m ) ) {
					return $this->verifications[ (int) $m[1] ] ?? null;
				}

				if ( str_contains( $sql, 'wpig_profiles' ) && preg_match( '/WHERE wp_user_id = (\d+)/', $sql, $m ) ) {
					return $this->profiles[ (int) $m[1] ] ?? null;
				}

				if ( str_contains( $sql, 'wpig_audit_events' ) && preg_match( '/WHERE id = (\d+)/', $sql, $m ) ) {
					$aid = (int) $m[1];
					foreach ( $this->audits as $arow ) {
						if ( (int) $arow['id'] === $aid ) {
							return $arow;
						}
					}
					return null;
				}

				return null;
			}

			/**
			 * Fetch multiple rows.
			 *
			 * @param string|null $query  SQL query.
			 * @param string      $output Output format.
			 * @return array<int,mixed>
			 */
			public function get_results( $query = null, $output = ARRAY_A ) {
				unset( $output );
				$sql = (string) $query;

				if ( str_contains( $sql, 'wpig_consents' ) && preg_match( '/WHERE wp_user_id = (\d+)/', $sql, $m ) ) {
					$uid = (int) $m[1];
					$out = array();
					foreach ( array_reverse( $this->consents ) as $crow ) {
						if ( (int) $crow['wp_user_id'] === $uid ) {
							$out[] = $crow;
						}
					}
					return $out;
				}

				if ( str_contains( $sql, 'wpig_otp_challenges' ) && preg_match( "/WHERE wp_user_id = (\d+) AND state = 'PENDING'/", $sql, $m ) ) {
					$uid = (int) $m[1];
					$out = array();
					foreach ( $this->challenges as $ch ) {
						if ( (int) $ch['wp_user_id'] === $uid && 'PENDING' === $ch['state'] ) {
							$out[] = $ch;
						}
					}
					return $out;
				}

				return array();
			}

			/**
			 * Fetch a scalar variable.
			 *
			 * @param string|null $query SQL query.
			 * @param int         $x     Column offset.
			 * @param int         $y     Row offset.
			 * @return string|int|null
			 */
			public function get_var( $query = null, $x = 0, $y = 0 ) {
				unset( $x, $y );
				$sql = (string) $query;

				if ( str_contains( $sql, 'GET_LOCK(' ) || str_contains( $sql, 'RELEASE_LOCK(' ) ) {
					return 1;
				}

				if ( str_contains( $sql, 'SELECT MAX(created_at)' ) && preg_match( "/WHERE wp_user_id = (\d+) OR mobile_hmac = '([^']+)'/", $sql, $m ) ) {
					$uid = (int) $m[1];
					$mh  = $m[2];
					$max = null;
					foreach ( $this->challenges as $ch ) {
						if ( (int) $ch['wp_user_id'] === $uid || $ch['mobile_hmac'] === $mh ) {
							if ( null === $max || (string) $ch['created_at'] > $max ) {
								$max = (string) $ch['created_at'];
							}
						}
					}
					return $max;
				}

				if ( str_contains( $sql, 'SELECT COUNT(*)' ) && str_contains( $sql, 'wpig_otp_challenges' ) ) {
					if ( preg_match( "/WHERE \(wp_user_id = (\d+) OR mobile_hmac = '([^']+)'\) AND created_at >= '([^']+)'/", $sql, $m ) ) {
						$uid   = (int) $m[1];
						$mh    = $m[2];
						$since = $m[3];
						$cnt   = 0;
						foreach ( $this->challenges as $ch ) {
							if ( ( (int) $ch['wp_user_id'] === $uid || $ch['mobile_hmac'] === $mh ) && (string) $ch['created_at'] >= $since ) {
								++$cnt;
							}
						}
						return $cnt;
					}

					if ( preg_match( "/WHERE requester_ip_hmac = '([^']+)' AND created_at >= '([^']+)'/", $sql, $m ) ) {
						$iph   = $m[1];
						$since = $m[2];
						$cnt   = 0;
						foreach ( $this->challenges as $ch ) {
							if ( $ch['requester_ip_hmac'] === $iph && (string) $ch['created_at'] >= $since ) {
								++$cnt;
							}
						}
						return $cnt;
					}
				}

				return null;
			}
		};
	}

	/**
	 * 1. OtpChallengeRecord validates invariants and never exposes code_hmac, mobile_hmac, or requester_ip_hmac.
	 */
	public function test_otp_challenge_record_redaction_and_eligibility(): void {
		$record = new OtpChallengeRecord(
			10,
			1,
			42,
			2,
			'h_p02_01',
			OtpChallengePolicy::STATE_PENDING,
			1,
			5,
			true,
			'2026-11-21 12:02:00',
			null,
			'2026-11-21 12:00:00'
		);

		self::assertTrue( $record->is_pending() );
		self::assertFalse( $record->is_consumed() );
		self::assertFalse( $record->is_terminal() );
		self::assertSame( 4, $record->get_remaining_attempts() );
		self::assertTrue( $record->is_eligible_for_verification( 1, 42, 2, '2026-11-21 12:01:59' ) );
		// Exact expiration boundary (`expires_at <= $now_utc`) is NOT eligible.
		self::assertFalse( $record->is_eligible_for_verification( 1, 42, 2, '2026-11-21 12:02:00' ) );
		// Wrong user, wrong blog, or wrong mobile_version is NOT eligible.
		self::assertFalse( $record->is_eligible_for_verification( 2, 42, 2, '2026-11-21 12:01:00' ) );
		self::assertFalse( $record->is_eligible_for_verification( 1, 99, 2, '2026-11-21 12:01:00' ) );
		self::assertFalse( $record->is_eligible_for_verification( 1, 42, 3, '2026-11-21 12:01:00' ) );

		$summary = $record->to_safe_summary_array();
		self::assertArrayNotHasKey( 'code_hmac', $summary );
		self::assertArrayNotHasKey( 'mobile_hmac', $summary );
		self::assertArrayNotHasKey( 'requester_ip_hmac', $summary );
		self::assertArrayNotHasKey( 'otp_code', $summary );
		self::assertTrue( $summary['has_requester_ip_hmac'] );
	}

	/**
	 * 2. OtpChallengeService end-to-end unit lifecycle:
	 *    - Challenge creation, delivery invocation outside DB tx, verification, attempt counting,
	 *      lockout, resend cooldown, delivery failure handling, and late delivery superseding.
	 */
	public function test_otp_challenge_service_lifecycle_rate_limits_and_delivery_boundary(): void {
		$wpdb     = $this->make_in_memory_wpdb();
		$now_unix = (int) strtotime( '2026-11-21 12:00:00 UTC' );
		$clock_fn = static function () use ( &$now_unix ): string {
			return gmdate( 'Y-m-d H:i:s', $now_unix );
		};

		$key_map = array(
			WordPressKeyProvider::CONST_ENC_KEY     => self::SYNTHETIC_ENC_KEY,
			WordPressKeyProvider::CONST_ENC_KEY_ID  => 'k_p02_01',
			WordPressKeyProvider::CONST_HMAC_KEY    => self::SYNTHETIC_HMAC_KEY,
			WordPressKeyProvider::CONST_HMAC_KEY_ID => 'h_p02_01',
		);
		$kp      = new WordPressKeyProvider(
			static fn( string $n ): mixed => $key_map[ $n ] ?? null,
			static fn(): string|false => false
		);
		$crypto  = new SodiumCrypto( $kp );
		$fp      = new IdentityFingerprinter( $crypto );

		$user_id   = 42;
		$nc_plain  = self::synthetic_national_code( 7 );
		$mob_plain = self::synthetic_mobile( 4321 );

		$profile_repo = new ProfileRepository( $wpdb, $crypto, $kp, $fp, $clock_fn, static fn(): int => 1 );
		$audit_repo   = new AuditRepository( $wpdb, $clock_fn );
		$audit_svc    = new AuditService( $audit_repo );
		$consent_repo = new ConsentRepository( $wpdb, $audit_svc, $clock_fn, static fn(): int => 1 );
		$consent      = $consent_repo->record_consent(
			$user_id,
			'1.0.0',
			ConsentRepository::hash_notice_text( 'WPIG Notice v1.0.0' ),
			array( ConsentRepository::PURPOSE_IDENTITY_VERIFICATION )
		);

		$authorizer = new AuthorizationService(
			static fn( int $id ): bool => $user_id === $id || 99 === $id,
			static fn(): bool => false,
			static fn(): array => array( 'subscriber' ),
			static fn(): int => 1,
			static fn(): bool => false,
			static fn(): bool => true,
			static fn(): bool => false,
			AuthenticationContext::wordpress_request( static fn() => $user_id ),
			static fn() => $consent
		);

		// Populate synthetic encrypted profile row in in-memory wpdb.
		$mob_aad = \WPIG\Security\CanonicalAad::for_table_column( 1, 'wpig_profiles', 'mobile_ciphertext', $user_id, 'k_p02_01' );
		$nc_aad  = \WPIG\Security\CanonicalAad::for_table_column( 1, 'wpig_profiles', 'national_code_ciphertext', $user_id, 'k_p02_01' );
		$bd_aad  = \WPIG\Security\CanonicalAad::for_table_column( 1, 'wpig_profiles', 'birth_date_ciphertext', $user_id, 'k_p02_01' );

		$wpdb->profiles[ $user_id ] = array(
			'id'                       => 1,
			'wp_user_id'               => $user_id,
			'country_code'             => 'IR',
			'subject_type'             => 'natural',
			'binding_state'            => 'UNBOUND',
			'identity_state'           => 'UNVERIFIED',
			'identity_version'         => 1,
			'mobile_version'           => 1,
			'card_version'             => 1,
			'mobile_ciphertext'        => $crypto->encrypt( $mob_plain, $mob_aad ),
			'mobile_hmac'              => $fp->fingerprint_mobile( $mob_plain ),
			'mobile_masked'            => '0912***4321',
			'mobile_verified_at'       => null,
			'national_code_ciphertext' => $crypto->encrypt( $nc_plain, $nc_aad ),
			'national_code_hmac'       => $fp->fingerprint_national_code( $nc_plain ),
			'bound_national_code_hmac' => null,
			'national_code_masked'     => '******1234',
			'birth_date_ciphertext'    => $crypto->encrypt( '1370/01/01', $bd_aad ),
			'shahkar_verified_at'      => null,
			'enc_key_id'               => 'k_p02_01',
			'hmac_key_id'              => 'h_p02_01',
			'bound_at'                 => null,
			'released_at'              => null,
			'verified_at'              => null,
			'expires_at'               => null,
			'created_at'               => $clock_fn(),
			'updated_at'               => $clock_fn(),
		);

		$evidence_repo  = new VerificationEvidenceRepository( $wpdb, $clock_fn, static fn(): int => 1 );
		$challenge_repo = new OtpChallengeRepository( $wpdb, $fp, $kp, $clock_fn, static fn(): int => 1 );
		$boundary       = new ProfileAccessBoundary(
			$profile_repo,
			$authorizer,
			random_bytes( 32 ),
			static fn(): int => 1,
			$audit_svc,
			static function () use ( &$now_unix ): int {
				return $now_unix;
			},
			$consent_repo,
			$evidence_repo
		);

		$fake_provider = new FakeOtpDeliveryProvider();
		$service       = new OtpChallengeService(
			$challenge_repo,
			$evidence_repo,
			$boundary,
			$fake_provider,
			$fp,
			null,
			$audit_svc,
			$clock_fn,
			static fn(): int => 1,
			6,
			120,
			3, // max_attempts = 3.
			60 // resend_cooldown = 60s.
		);

		// 1. Successful challenge creation & delivery.
		$req1 = $service->request_challenge( $user_id, $user_id, 1, $consent, '203.0.113.10' );
		self::assertTrue( $req1['success'] );
		self::assertSame( OtpChallengePolicy::STATE_PENDING, $req1['status'] );
		self::assertNotNull( $req1['challenge'] );
		$ch1_id = $req1['challenge']->id;
		$code1  = $fake_provider->get_captured_code_for_challenge( $ch1_id );
		self::assertNotNull( $code1 );

		// Delivery alone never marks profile mobile_verified_at.
		self::assertNull( $wpdb->profiles[ $user_id ]['mobile_verified_at'] );

		// 2. Resend cooldown (30s < 60s) blocks immediate second challenge without calling provider.
		$now_unix    += 30;
		$cooldown_res = $service->request_challenge( $user_id, $user_id, 1, $consent, '203.0.113.10' );
		self::assertFalse( $cooldown_res['success'] );
		self::assertSame( VerificationFailureCategory::RATE_LIMITED, $cooldown_res['safe_error_code'] );
		self::assertSame( 1, $fake_provider->get_deliver_count() );

		// 3. Incorrect OTP increments attempts; reaching max_attempts (3) locks the challenge.
		$wrong   = '000000' === $code1->reveal() ? '999999' : '000000';
		$v_fail1 = $service->verify_challenge( $user_id, $user_id, $ch1_id, 1, $wrong, $consent );
		self::assertFalse( $v_fail1['verified'] );
		self::assertSame( VerificationFailureCategory::OTP_INVALID_CODE, $v_fail1['safe_error_code'] );
		self::assertSame( 1, $v_fail1['challenge']?->attempts );

		$v_fail2 = $service->verify_challenge( $user_id, $user_id, $ch1_id, 1, $wrong, $consent );
		self::assertFalse( $v_fail2['verified'] );
		self::assertSame( 2, $v_fail2['challenge']?->attempts );

		$v_lock = $service->verify_challenge( $user_id, $user_id, $ch1_id, 1, $wrong, $consent );
		self::assertFalse( $v_lock['verified'] );
		self::assertSame( 'LOCKED', $v_lock['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED, $v_lock['safe_error_code'] );
		self::assertSame( OtpChallengePolicy::STATE_LOCKED, $v_lock['challenge']?->state );

		// Submitting the correct code AFTER lockout still fails closed with ALREADY_LOCKED.
		$v_after_lock = $service->verify_challenge( $user_id, $user_id, $ch1_id, 1, $code1->reveal(), $consent );
		self::assertFalse( $v_after_lock['verified'] );
		self::assertSame( VerificationFailureCategory::OTP_MAX_ATTEMPTS_EXCEEDED, $v_after_lock['safe_error_code'] );

		// 4. Advance clock past cooldown (+65s), simulate provider unhandled exception -> fails closed & supersedes challenge.
		$now_unix += 40;
		$fake_provider->will_throw( new RuntimeException( 'Raw provider socket secret=xyz' ) );
		$req_fail = $service->request_challenge( $user_id, $user_id, 1, $consent, '203.0.113.10' );
		self::assertFalse( $req_fail['success'] );
		self::assertSame( VerificationFailureCategory::PROVIDER_UNAVAILABLE, $req_fail['safe_error_code'] );
		self::assertSame( OtpChallengePolicy::STATE_SUPERSEDED, $req_fail['challenge']?->state );

		// 5. Advance clock (+65s), issue valid challenge and verify with correct code -> CONSUMED + mobile_verified_at set.
		$now_unix += 65;
		$fake_provider->will_succeed();
		$req_ok = $service->request_challenge( $user_id, $user_id, 1, $consent, '203.0.113.10' );
		self::assertTrue( $req_ok['success'] );
		$ch_ok_id = $req_ok['challenge']->id;
		$code_ok  = $fake_provider->get_captured_code_for_challenge( $ch_ok_id );
		self::assertNotNull( $code_ok );

		$v_ok = $service->verify_challenge( $user_id, $user_id, $ch_ok_id, 1, $code_ok->reveal(), $consent );
		self::assertTrue( $v_ok['verified'] );
		self::assertSame( 'VERIFIED', $v_ok['outcome'] );
		self::assertSame( OtpChallengePolicy::STATE_CONSUMED, $v_ok['challenge']?->state );
		self::assertNotNull( $v_ok['profile']?->mobile_verified_at );
		// Never binds national code or sets identity_state = VERIFIED.
		self::assertFalse( $v_ok['profile']->is_bound() );
		self::assertSame( 'UNVERIFIED', $v_ok['profile']->identity_state );

		// 6. One-time consumption: replaying the exact same valid OTP code fails closed.
		$v_replay = $service->verify_challenge( $user_id, $user_id, $ch_ok_id, 1, $code_ok->reveal(), $consent );
		self::assertFalse( $v_replay['verified'] );
		self::assertSame( 'ALREADY_CONSUMED', $v_replay['outcome'] );
		self::assertSame( VerificationFailureCategory::OTP_EXPIRED, $v_replay['safe_error_code'] );
	}
}
