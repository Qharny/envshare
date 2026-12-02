// The CLI against the real relay (packages/envshare_relay) over HTTP, with
// the relay's own GitHub checks switched on. Storage is in memory, or
// PostgreSQL when RELAY_TEST_DATABASE_URL is set (every table is dropped).
import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:envshare_relay/envshare_relay.dart' as relay;
import 'package:postgres/postgres.dart';
import 'package:shelf/shelf_io.dart' as io;
import 'package:test/test.dart';

import 'support/world.dart';

/// The relay asks the same fake GitHub as the CLI.
class _RelayGithub implements relay.GithubKeys {
  _RelayGithub(this.github);
  final FakeGithub github;

  @override
  Future<List<SshPublicKey>?> keysFor(String username) async {
    try {
      return await github.keysFor(username);
    } on CliException {
      return null;
    }
  }
}

final databaseUrl = Platform.environment['RELAY_TEST_DATABASE_URL'];

Future<relay.RelayStore> _store() async {
  if (databaseUrl == null) return relay.MemoryStore();
  final pool = Pool.withUrl(databaseUrl!);
  await pool.execute('DROP TABLE IF EXISTS message_recipients, messages, '
      'revocations, request_signatures, devices, schema_migrations CASCADE');
  final store = relay.PostgresStore(pool);
  await store.migrate();
  return store;
}

/// Set to test a relay running elsewhere (e.g. the Docker image) instead of
/// one started in-process. That relay checks GitHub on its own, so run it
/// with GITHUB_CHECK=false unless it can reach github.com.
final externalRelay = Platform.environment['RELAY_TEST_URL'];

Future<World> realWorld() => World.withRelay((github) async {
      if (externalRelay != null) {
        return (Uri.parse(externalRelay!), () async {});
      }
      final store = await _store();
      final r = relay.Relay(
        store: store,
        github: _RelayGithub(github),
        ssh: relay.SshVerifier(),
        limits: relay.RateLimits.unlimited,
      );
      final server = await io.serve(r.handler, InternetAddress.loopbackIPv4, 0);
      return (
        Uri.parse('http://127.0.0.1:${server.port}'),
        () async {
          await server.close(force: true);
          await store.close();
        },
      );
    });

Map<String, Object?> jsonOf(CliResult r) =>
    jsonDecode(r.out) as Map<String, Object?>;

const dotenv = 'APP_NAME=pocket-spend\nSTRIPE_KEY=sk_test_abc123\n';

void main() {
  late World world;
  setUp(() async => world = await realWorld());
  tearDown(() async => world.dispose());

  test('init, send to several people and devices, pull, burn', () async {
    final qharny = await world.person('qharny').init();
    final kofi = await world.person('kofi').init();
    final kofiDesktop = await world.person('kofi').init(device: 'desktop');
    final ama = await world.person('ama').init();
    qharny.writeFile('.env.staging', dotenv);

    final doctor = await qharny.run(['doctor', '--json']);
    expect(doctor.code, 0, reason: '$doctor');

    final sent = await qharny.run([
      'send',
      '.env.staging',
      '--to',
      'kofi,ama',
      '--expires',
      '2h',
      '--json'
    ]);
    expect(sent.code, 0, reason: '$sent');
    final id = jsonOf(sent)['id'] as String;

    for (final who in [kofi, kofiDesktop, ama]) {
      final inbox = jsonOf(await who.run(['inbox', '--json']));
      expect((inbox['messages'] as List).single, containsPair('id', id));
      final pulled = await who.run(['pull', '--json']);
      expect(pulled.code, 0, reason: '${who.github}: $pulled');
      expect(DotenvDocument.parse(who.readFile('.env')).values['STRIPE_KEY'],
          'sk_test_abc123');
      expect((await who.run(['pull', id])).code, ExitCode.notFound,
          reason: 'burned for this device');
    }
  });

  test('run, cancel', () async {
    final qharny = await world.person('qharny').init();
    final kofi = await world.person('kofi').init();
    qharny.writeFile('.env', dotenv);

    await qharny.run(['send', '.env', '--to', 'kofi']);
    final r = await kofi
        .run(['run', '--', 'sh', '-c', r'printf %s "$APP_NAME" > out']);
    expect(r.code, 0, reason: '$r');
    expect(kofi.readFile('out'), 'pocket-spend');

    final id = jsonOf(
        await qharny.run(['send', '.env', '--to', 'kofi', '--json']))['id'];
    expect((await kofi.run(['cancel', '$id'])).code, ExitCode.verification,
        reason: 'only the sender can cancel');
    expect((await qharny.run(['cancel', '$id'])).code, 0);
    expect(
        (await kofi.run(['inbox', '--json'])).out, contains('"messages": []'));
  });

  test('device revoke, by device and by SSH key, is honoured by senders',
      () async {
    final qharny = await world.person('qharny').init();
    final kofi = await world.person('kofi').init();
    final old = await world.person('kofi').init(device: 'old');
    final older = await world.person('kofi').init(device: 'older');
    qharny.writeFile('.env', dotenv);

    final byDevice =
        await kofi.run(['device', 'revoke', 'old'], tty: true, answers: ['y']);
    expect(byDevice.code, 0, reason: '$byDevice');
    final bySsh = await kofi.run(
        ['device', 'revoke', 'older', '--ssh-key', kofi.sshKey],
        tty: true,
        answers: ['y']);
    expect(bySsh.code, 0, reason: '$bySsh');

    final list = jsonOf(await qharny
        .run(['send', '.env', '--to', 'kofi', '--dry-run', '--json']));
    final devices =
        ((list['recipients'] as List).single as Map)['devices'] as List;
    expect(devices.map((d) => (d as Map)['name']), ['laptop']);

    expect((await qharny.run(['send', '.env', '--to', 'kofi'])).code, 0);
    expect((await old.run(['inbox'])).code, ExitCode.verification,
        reason: 'the relay refuses revoked devices');
    expect((await older.run(['inbox'])).code, ExitCode.verification);
    expect((await kofi.run(['pull'])).code, 0);
  });

  test('a person without SSH keys on GitHub, after a fingerprint check',
      () async {
    final qharny = await world.person('qharny').init();
    final ama = await world.person('ama', onGithub: false).init();
    qharny.writeFile('.env', dotenv);
    expect((await qharny.run(['send', '.env', '--to', 'ama'])).code,
        ExitCode.needsHuman);
    final fp =
        jsonOf(await ama.run(['whoami', '--json']))['fingerprint'] as String;
    expect(
        (await qharny.run(['trust', 'ama', '--fingerprint', fp], tty: true))
            .code,
        0);
    expect((await qharny.run(['send', '.env', '--to', 'ama'])).code, 0);
    expect((await ama.run(['pull'])).code, 0);
  });
}
