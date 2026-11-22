<?php
/**
 * Shared database transaction manager coordinating nested transactions per `wpdb` connection.
 *
 * @package WPIG\Storage
 */

declare(strict_types=1);

namespace WPIG\Storage;

use wpdb;

/**
 * Coordinates `START TRANSACTION`, `COMMIT`, and `ROLLBACK` per `wpdb` object identity (`spl_object_id`)
 * across multiple repositories (`ProfileRepository`, `OtpChallengeRepository`, `VerificationEvidenceRepository`).
 *
 * Security & Concurrency Invariants (Phase P02-C — Section 11 Transaction Ownership):
 * - Prevents an inner repository call on the same `wpdb` connection from issuing a premature
 *   `START TRANSACTION` or `COMMIT` while an outer repository transaction is still in progress
 *   (MySQL/MariaDB implicitly commits any active transaction when a second `START TRANSACTION` is issued).
 * - Guarantees that if any exception is thrown at any nesting depth, the outermost transaction owner
 *   rolls back the entire unit of work on that `wpdb` connection.
 * - Exposes `is_in_transaction(wpdb $wpdb)` so `SecureHttpClient` and provider adapters can
 *   verify and enforce that NO database transaction is held open during outbound HTTP calls.
 */
final class DatabaseTransactionManager {

	/**
	 * Map of `spl_object_id(wpdb) => nesting_depth`.
	 *
	 * @var array<int,int>
	 */
	private static array $connection_depths = array();

	/**
	 * Check whether the given `wpdb` connection currently has an open transaction managed by WPIG.
	 *
	 * @param wpdb|null $wpdb Optional `wpdb` instance (defaults to `$GLOBALS['wpdb']` if available).
	 */
	public static function is_in_transaction( ?wpdb $wpdb = null ): bool {
		$target = $wpdb ?? ( isset( $GLOBALS['wpdb'] ) && $GLOBALS['wpdb'] instanceof wpdb ? $GLOBALS['wpdb'] : null );
		if ( ! $target instanceof wpdb ) {
			return false;
		}

		$conn_id = spl_object_id( $target );
		return ( self::$connection_depths[ $conn_id ] ?? 0 ) > 0;
	}

	/**
	 * Assert that two `wpdb` instances refer to the exact same database connection object.
	 *
	 * @param wpdb $first  First `wpdb` connection.
	 * @param wpdb $second Second `wpdb` connection.
	 * @throws StorageException If the two repositories do not share the same `wpdb` connection instance.
	 */
	public static function assert_same_connection( wpdb $first, wpdb $second ): void {
		if ( $first !== $second ) {
			StorageException::raise(
				StorageException::CODE_DATABASE_ERROR,
				'Atomic cross-repository transaction requires both repositories to share the same wpdb database connection.'
			);
		}
	}

	/**
	 * Execute a callback inside a database transaction (`START TRANSACTION` ... `COMMIT`/`ROLLBACK`)
	 * tracked per `wpdb` connection instance.
	 *
	 * @template T
	 * @param wpdb         $wpdb     WordPress database connection.
	 * @param callable():T $callback Transactional callback.
	 * @return T
	 * @throws \Throwable Re-throws any exception after rolling back at the outermost depth.
	 */
	public static function run( wpdb $wpdb, callable $callback ): mixed {
		$conn_id      = spl_object_id( $wpdb );
		$current      = self::$connection_depths[ $conn_id ] ?? 0;
		$is_outermost = 0 === $current;

		if ( $is_outermost ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
			$started = $wpdb->query( 'START TRANSACTION' );
			if ( false === $started ) {
				StorageException::raise(
					StorageException::CODE_DATABASE_ERROR,
					'Unable to start database transaction.'
				);
			}
		}

		self::$connection_depths[ $conn_id ] = $current + 1;

		try {
			$result = $callback();
			--self::$connection_depths[ $conn_id ];

			if ( $is_outermost ) {
				unset( self::$connection_depths[ $conn_id ] );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
				$committed = $wpdb->query( 'COMMIT' );
				if ( false === $committed ) {
					StorageException::raise(
						StorageException::CODE_DATABASE_ERROR,
						'Unable to commit database transaction.'
					);
				}
			}

			return $result;
		} catch ( \Throwable $e ) {
			--self::$connection_depths[ $conn_id ];

			if ( $is_outermost ) {
				unset( self::$connection_depths[ $conn_id ] );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction rollback on error.
				$wpdb->query( 'ROLLBACK' );
			}

			throw $e;
		}
	}
}
