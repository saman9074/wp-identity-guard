<?php
/**
 * Real MariaDB multi-connection concurrency audit tests (Phase P02-E).
 *
 * @package WPIG\Tests\Integration
 */

declare(strict_types=1);
// phpcs:disable Squiz.Commenting,Generic.CodeAnalysis.UnusedFunctionParameter,Generic.Commenting.DocComment

namespace WPIG\Tests\Integration;

use mysqli;
use PHPUnit\Framework\TestCase;

/**
 * Verifies real cross-connection advisory locking in MariaDB.
 */
final class SecurityAuditConcurrencyIntegrationTest extends TestCase {

	public function test_two_independent_mariadb_connections_cannot_acquire_same_shahkar_advisory_lock(): void {
		if ( ! defined( 'DB_HOST' ) || ! defined( 'DB_USER' ) || ! defined( 'DB_PASSWORD' ) || ! defined( 'DB_NAME' ) ) {
			self::markTestSkipped( 'WordPress DB constants are not defined.' );
		}

		$conn1 = new mysqli( DB_HOST, DB_USER, DB_PASSWORD, DB_NAME );
		$conn2 = new mysqli( DB_HOST, DB_USER, DB_PASSWORD, DB_NAME );

		self::assertSame( 0, $conn1->connect_errno );
		self::assertSame( 0, $conn2->connect_errno );

		$lock_name = 'wpig_shahkar_1_999999';

		try {
			$res1 = $conn1->query( "SELECT GET_LOCK('{$lock_name}', 0) AS acquired" );
			self::assertNotFalse( $res1 );
			$row1 = $res1->fetch_assoc();
			self::assertSame( '1', (string) ( $row1['acquired'] ?? '' ) );

			// Second independent connection must immediately fail to acquire the same lock (timeout 0).
			$res2 = $conn2->query( "SELECT GET_LOCK('{$lock_name}', 0) AS acquired" );
			self::assertNotFalse( $res2 );
			$row2 = $res2->fetch_assoc();
			self::assertSame( '0', (string) ( $row2['acquired'] ?? '' ) );

			// Release on conn1, then conn2 can acquire.
			$conn1->query( "SELECT RELEASE_LOCK('{$lock_name}')" );
			$res3 = $conn2->query( "SELECT GET_LOCK('{$lock_name}', 0) AS acquired" );
			self::assertNotFalse( $res3 );
			$row3 = $res3->fetch_assoc();
			self::assertSame( '1', (string) ( $row3['acquired'] ?? '' ) );
			$conn2->query( "SELECT RELEASE_LOCK('{$lock_name}')" );
		} finally {
			$conn1->close();
			$conn2->close();
		}
	}
}
