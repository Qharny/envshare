import 'dart:io';

import 'package:envshare_relay/envshare_relay.dart';
import 'package:postgres/postgres.dart';
import 'package:test/test.dart';

import 'store_contract.dart';

/// Set to a throwaway database to run the PostgreSQL tests, e.g.
/// `postgresql://envshare:envshare@127.0.0.1:5432/envshare_test?sslmode=disable`.
/// Every table in it is dropped.
final testDatabaseUrl = Platform.environment['RELAY_TEST_DATABASE_URL'];

Future<PostgresStore> freshPostgresStore(String url) async {
  final pool = Pool.withUrl(url);
  await pool.execute('DROP TABLE IF EXISTS message_recipients, messages, '
      'revocations, request_signatures, devices, schema_migrations CASCADE');
  final store = PostgresStore(pool);
  await store.migrate();
  await store.migrate(); // idempotent
  return store;
}

void main() {
  group('MemoryStore', () => storeContract(() async => MemoryStore()));

  group('PostgresStore', () {
    storeContract(() => freshPostgresStore(testDatabaseUrl!));
  },
      skip: testDatabaseUrl == null
          ? 'set RELAY_TEST_DATABASE_URL to run'
          : false);
}
