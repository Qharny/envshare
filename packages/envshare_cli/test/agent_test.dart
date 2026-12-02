// Agent mode: the new-recipient guard with `approve`, and the key agent
// behind `unlock` / `lock`.
import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_cli/src/services/key_agent.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support/world.dart';

Map<String, Object?> jsonOf(CliResult r) =>
    jsonDecode(r.out) as Map<String, Object?>;

String hintOf(CliResult r) =>
    (jsonOf(r)['error'] as Map)['hint'] as String? ?? '';

const dotenv = 'APP_NAME=pocket-spend\nSTRIPE_KEY=sk_test_abc123\n';
const pass = 'correct horse battery';

void main() {
  late World world;
  setUp(() async => world = await World.create());
  tearDown(() async => world.dispose());

  group('new-recipient guard', () {
    late Person qharny;
    setUp(() async {
      qharny = await world.person('qharny').init();
      await world.person('kofi').init();
      qharny.writeFile('.env', dotenv);
    });

    test('an agent cannot send to someone new until the user approves',
        () async {
      final stopped =
          await qharny.send(['.env', '--to', 'kofi', '--json'], tty: false);
      expect(stopped.code, ExitCode.needsHuman);
      expect(stopped.err, contains('kofi has never received secrets from you'));
      final hint = hintOf(stopped);
      final id =
          RegExp(r'envshare approve ([0-9A-F]{8})').firstMatch(hint)![1]!;
      expect(world.relay.messages, isEmpty);

      final list = jsonOf(await qharny.run(['approve', '--json']));
      expect((list['pending'] as List).single, containsPair('id', id));

      expect((await qharny.run(['approve', id])).code, ExitCode.needsHuman,
          reason: 'an agent cannot approve');
      final declined =
          await qharny.run(['approve', id], tty: true, answers: ['n']);
      expect(declined.code, ExitCode.usage);

      final approved =
          await qharny.run(['approve', id], tty: true, answers: ['y']);
      expect(approved.code, 0, reason: '$approved');
      expect(approved.out, contains('kofi'));
      expect(approved.out, contains('verified via GitHub'));

      final sent = await qharny.send(['.env', '--to', 'kofi'], tty: false);
      expect(sent.code, 0, reason: '$sent');
      expect((await qharny.run(['approve', id], tty: true)).code,
          ExitCode.notFound,
          reason: 'used up');
    });

    test('a person at a terminal can send to someone new directly', () async {
      expect((await qharny.send(['.env', '--to', 'kofi'])).code, 0);
    });

    test('dry runs are allowed for agents and show first contact', () async {
      final r = await qharny
          .send(['.env', '--to', 'kofi', '--dry-run', '--json'], tty: false);
      expect(r.code, 0, reason: '$r');
      expect(((jsonOf(r)['recipients'] as List).single as Map)['first_contact'],
          true);
    });
  });

  group('unlock and the key agent', () {
    late Person qharny, kofi;
    setUp(() async {
      qharny = await world.person('qharny');
      final init = await qharny.run(
          ['init', '--github', 'qharny', '--device-name', 'laptop'],
          tty: true,
          answers: [pass, pass]);
      expect(init.code, 0, reason: '$init');
      kofi = await world.person('kofi').init();
      kofi.writeFile('.env', dotenv);
      expect((await kofi.send(['.env', '--to', 'qharny'])).code, 0);
    });

    test('locked: agents are told to ask for unlock; unlocked: they work',
        () async {
      final locked = await qharny.run(['pull', '--json']);
      expect(locked.code, ExitCode.needsHuman);
      expect(hintOf(locked), contains('envshare unlock'));

      expect((await qharny.run(['unlock'])).code, ExitCode.needsHuman,
          reason: 'unlocking is for the person, not the agent');
      final unlocked = await qharny.run(['unlock', '--ttl', '30m'],
          tty: true, answers: [pass]);
      expect(unlocked.code, 0, reason: '$unlocked');

      final doctor = jsonOf(await qharny.run(['doctor', '--json']));
      final agentCheck = (doctor['checks'] as List)
          .cast<Map<String, Object?>>()
          .singleWhere((c) => c['check'] == 'key_agent');
      expect(agentCheck['status'], 'ok');

      // An agent now pulls without any passphrase.
      final pulled = await qharny.run(['pull', '--json']);
      expect(pulled.code, 0, reason: '$pulled');
      expect(DotenvDocument.parse(qharny.readFile('.env')).values['STRIPE_KEY'],
          'sk_test_abc123');

      // ...and can send to someone approved, signing through the agent.
      qharny.writeFile('.env.out', dotenv);
      final first =
          await qharny.send(['.env.out', '--to', 'kofi', '--json'], tty: false);
      expect(first.code, ExitCode.needsHuman,
          reason: 'pins are not written through the agent');
      final id =
          RegExp(r'approve ([0-9A-F]{8})').firstMatch(hintOf(first))![1]!;
      final approve =
          await qharny.run(['approve', id], tty: true, answers: ['y', pass]);
      expect(approve.code, 0,
          reason: 'approve needs the passphrase itself: $approve');
      final sent = await qharny.send(['.env.out', '--to', 'kofi'], tty: false);
      expect(sent.code, 0, reason: '$sent');
      expect((await kofi.run(['pull', '--out', 'got.env'])).code, 0);

      expect((await qharny.run(['lock'])).code, 0);
      expect((await qharny.run(['inbox'])).code, ExitCode.needsHuman);
    }, timeout: const Timeout(Duration(minutes: 2)));

    test('the agent only signs envelopes and relay requests', () async {
      await qharny.run(['unlock'], tty: true, answers: [pass]);
      final client = KeyAgentClient(KeyAgentLocation(qharny.configDir).find()!);

      Future<Object?> sign(String context, String body) => client.request({
            'op': 'sign',
            'msg': base64.encode(utf8.encode('$context\n$body')),
          });

      await sign(SigningContext.request, 'GET\n/v1/inbox');
      for (final refused in [
        SigningContext.knownKeys,
        SigningContext.revocation,
        'envshare-key-v1',
        '',
      ]) {
        expect(() => sign(refused, '{}'), throwsA(isA<CliException>()),
            reason: refused);
      }
      expect(
        () => client.request({'op': 'export'}),
        throwsA(isA<CliException>()),
      );
      // The socket is private to this user.
      final mode = FileStat.statSync(client.path).mode & 0x1ff;
      expect(mode.toRadixString(8), '600');
    });

    test('trust changes and revocations still need the passphrase', () async {
      await qharny.run(['unlock'], tty: true, answers: [pass]);
      await world.person('ama').init();
      final trust =
          await qharny.run(['trust', 'ama'], tty: true, answers: ['y']);
      expect(trust.code, ExitCode.usage, reason: 'no passphrase was given');
      final ok =
          await qharny.run(['trust', 'ama'], tty: true, answers: [pass, 'y']);
      expect(ok.code, 0, reason: '$ok');
    }, timeout: const Timeout(Duration(minutes: 2)));
  });

  test('a config directory too deep for a Unix socket still works', () async {
    final q = await world.person('qharny');
    final deep = p.join(q.home, 'a' * 40, 'b' * 40, 'envshare');
    final vars = {'ENVSHARE_HOME': deep};
    final init = await q.run(
        ['init', '--github', 'qharny', '--device-name', 'laptop'],
        tty: true,
        answers: [pass, pass],
        vars: vars);
    expect(init.code, 0, reason: '$init');
    final unlocked =
        await q.run(['unlock'], tty: true, answers: [pass], vars: vars);
    expect(unlocked.code, 0, reason: '$unlocked');
    final socket = KeyAgentLocation(deep).find()!;
    expect(socket, startsWith('/tmp/envshare-'));
    expect((FileStat.statSync(p.dirname(socket)).mode & 0x1ff).toRadixString(8),
        '700');
    expect((await q.run(['inbox', '--json'], vars: vars)).code, 0,
        reason: 'agent mode works through the relocated socket');
    expect((await q.run(['lock'], vars: vars)).code, 0);
    expect(Directory(p.dirname(socket)).existsSync(), isFalse,
        reason: 'the private directory is cleaned up');
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('the key agent stops at its time limit and removes its socket',
      () async {
    final dir = await Directory.systemTemp.createTemp('ka-');
    final path = p.join(dir.path, 'agent.sock');
    final keys = await DeviceKeyPair.generate();
    final server =
        await KeyAgentServer.start(path, keys, const Duration(seconds: 1));
    final client = KeyAgentClient(path);
    expect(await client.keysFor(keys.publicKeys), isNotNull);
    expect(await client.keysFor((await DeviceKeyPair.generate()).publicKeys),
        isNull,
        reason: 'different identity');
    await server.done.timeout(const Duration(seconds: 5));
    expect(File(path).existsSync(), isFalse);
    expect(await client.keysFor(keys.publicKeys), isNull);
    await dir.delete(recursive: true);
  });
}
