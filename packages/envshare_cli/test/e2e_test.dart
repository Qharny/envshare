// End-to-end tests: real commands, real ssh-keygen, real crypto, against an
// in-memory relay and a fake github.com/<user>.keys.
import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support/world.dart';

const staging = '''
# staging
APP_NAME=pocket-spend
DATABASE_URL=postgres://u:p@db.example.com:5432/app
STRIPE_KEY=sk_test_abc123
''';

Map<String, Object?> jsonOf(CliResult r) =>
    jsonDecode(r.out) as Map<String, Object?>;

void main() {
  late World world;

  setUpAll(() async {
    final ok = await SshKeygen().available();
    if (!ok) fail('These tests need ssh-keygen (OpenSSH 8.1+) on PATH.');
  });
  setUp(() async => world = await World.create());
  tearDown(() async => world.dispose());

  group('init and identity', () {
    test('init registers a device that verifies via GitHub', () async {
      final q = await world.person('qharny').init();
      final id = jsonOf(await q.run(['whoami', '--json']));
      expect(id['github'], 'qharny');
      expect(id['status'], 'github');
      expect(id['fingerprint'],
          matches(RegExp(r'^([0-9A-F]{4}-){4}[0-9A-F]{4}$')));

      final identity = p.join(q.configDir, 'identity.json');
      expect(
          (FileStat.statSync(identity).mode & 0x1ff).toRadixString(8), '600');
      expect(
          File(identity).readAsStringSync(), isNot(contains('BEGIN OPENSSH')));
    });

    test('init refuses an SSH key that is not on GitHub', () async {
      final q = await world.person('qharny');
      world.github.keys['qharny'] =
          'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n';
      final r = await q.run(['init', '--github', 'qharny', '--no-passphrase']);
      expect(r.code, ExitCode.usage, reason: '$r');
      expect(r.err,
          contains('is not one of the SSH keys on github.com/qharny.keys'));
    });

    test('a passphrase needs a person: refused in agent mode', () async {
      final q = await world.person('qharny');
      final r = await q.run(['init', '--github', 'qharny']);
      expect(r.code, ExitCode.needsHuman);
    });

    test('passphrase-protected identity: unlocks in a terminal, stops an agent',
        () async {
      final q = await world.person('qharny');
      final init = await q.run(
        ['init', '--github', 'qharny', '--device-name', 'laptop'],
        tty: true,
        answers: ['correct horse battery', 'correct horse battery'],
      );
      expect(init.code, 0, reason: '$init');
      expect(
        File(p.join(q.configDir, 'identity.json')).readAsStringSync(),
        contains('argon2id'),
      );
      final agent = await q.run(['inbox', '--json']);
      expect(agent.code, ExitCode.needsHuman);
      expect((jsonOf(agent)['error'] as Map)['exit_code'], 6);

      final human =
          await q.run(['inbox'], tty: true, answers: ['correct horse battery']);
      expect(human.code, 0, reason: '$human');
      expect(human.out, contains('No messages waiting'));
    }, timeout: const Timeout(Duration(minutes: 2)));

    test('doctor reports a healthy setup as JSON', () async {
      final q = await world.person('qharny').init();
      final r = await q.run(['doctor', '--json']);
      expect(r.code, 0, reason: '$r');
      final checks = {
        for (final c
            in (jsonOf(r)['checks'] as List).cast<Map<String, Object?>>())
          c['check']: c['status'],
      };
      expect(checks['openssh'], 'ok');
      expect(checks['identity_permissions'], 'ok');
      expect(checks['registration'], 'ok');
      expect(checks['agent_mode'], 'ok');
    });
  });

  group('send and pull', () {
    late Person qharny, kofi;
    setUp(() async {
      qharny = await world.person('qharny').init();
      kofi = await world.person('kofi').init();
      qharny.writeFile('.env.staging', staging);
    });

    test('happy path: send, inbox, pull writes a 600 file, then it burns',
        () async {
      final sent = await qharny.run([
        'send',
        '.env.staging',
        '--to',
        'kofi',
        '--expires',
        '4h',
        '--json'
      ]);
      expect(sent.code, 0, reason: '$sent');
      final id = jsonOf(sent)['id'] as String;
      expect(jsonOf(sent)['variables'], 3);
      expect(sent.err, contains('kofi'));

      final inbox = jsonOf(await kofi.run(['inbox', '--json']));
      final msgs = (inbox['messages'] as List).cast<Map<String, Object?>>();
      expect(msgs.single['id'], id);
      expect(msgs.single['label'], '.env.staging');
      expect((msgs.single['from'] as Map)['github'], 'qharny');

      final pulled = await kofi.run(['pull', '--json']);
      expect(pulled.code, 0, reason: '$pulled');
      final pj = jsonOf(pulled);
      expect(pj['variables'], 3);
      expect((pj['from'] as Map)['trust'], 'github');
      expect(DotenvDocument.parse(kofi.readFile('.env')).values, {
        'APP_NAME': 'pocket-spend',
        'DATABASE_URL': 'postgres://u:p@db.example.com:5432/app',
        'STRIPE_KEY': 'sk_test_abc123',
      });
      final mode = FileStat.statSync(p.join(kofi.project, '.env')).mode & 0x1ff;
      expect(mode.toRadixString(8), '600');
      // Values never appear in output.
      expect(pulled.out + pulled.err, isNot(contains('sk_test_abc123')));

      expect(world.relay.messages, isEmpty, reason: 'deleted after ack');
      final again = await kofi.run(['pull', id]);
      expect(again.code, ExitCode.notFound);
    });

    test('merge keeps local variables and comments', () async {
      kofi.writeFile('.env', '# mine\nLOCAL_ONLY=1\nDATABASE_URL=old\n');
      await qharny.run(['send', '.env.staging', '--to', 'kofi']);
      final r = await kofi.run(['pull', '--merge', '--json']);
      expect(r.code, 0, reason: '$r');
      final changes = {
        for (final c
            in (jsonOf(r)['changes'] as List).cast<Map<String, Object?>>())
          c['key']: c['change'],
      };
      expect(changes, {
        'APP_NAME': 'added',
        'DATABASE_URL': 'changed',
        'STRIPE_KEY': 'added',
      });
      final text = kofi.readFile('.env');
      expect(text, startsWith('# mine\nLOCAL_ONLY=1\n'));
      expect(text,
          contains('DATABASE_URL=postgres://u:p@db.example.com:5432/app'));
    });

    test('an existing file without --merge/--overwrite needs a choice',
        () async {
      kofi.writeFile('.env', 'A=1\n');
      await qharny.run(['send', '.env.staging', '--to', 'kofi']);
      final r = await kofi.run(['pull']);
      expect(r.code, ExitCode.usage);
      expect(world.relay.messages, hasLength(1), reason: 'not burned');
      final human =
          await kofi.run(['pull'], tty: true, answers: ['overwrite', 'n']);
      expect(human.code, 0, reason: '$human');
      expect(kofi.readFile('.env'), isNot(contains('A=1')));
    });

    test('--only and --exclude, and a typo in --exclude is an error', () async {
      final typo = await qharny.run(
          ['send', '.env.staging', '--to', 'kofi', '--exclude', 'STRIPE_KYE']);
      expect(typo.code, ExitCode.usage);
      expect(world.relay.messages, isEmpty);

      await qharny.run(
          ['send', '.env.staging', '--to', 'kofi', '--exclude', 'STRIPE_KEY']);
      await kofi.run(['pull']);
      expect(DotenvDocument.parse(kofi.readFile('.env')).values.keys,
          ['APP_NAME', 'DATABASE_URL']);
    });

    test('run starts a command with the variables, writing nothing', () async {
      await qharny.run(['send', '.env.staging', '--to', 'kofi']);
      final r = await kofi.run([
        'run',
        '--',
        'sh',
        '-c',
        r'printf %s "$STRIPE_KEY" > out.txt; exit 7'
      ]);
      expect(r.code, 7, reason: 'exit code of the command');
      expect(kofi.readFile('out.txt'), 'sk_test_abc123');
      expect(kofi.exists('.env'), isFalse);
      expect(world.relay.messages, isEmpty);
    });

    test('dry run shows recipients and sends nothing', () async {
      final r = await qharny
          .run(['send', '.env.staging', '--to', 'kofi', '--dry-run', '--json']);
      expect(r.code, 0, reason: '$r');
      final rec = (jsonOf(r)['recipients'] as List).single as Map;
      expect(rec['github'], 'kofi');
      expect(((rec['devices'] as List).single as Map)['trust'], 'github');
      expect(world.relay.messages, isEmpty);
    });

    test('cancel withdraws an unread message', () async {
      final id = jsonOf(await qharny
          .run(['send', '.env.staging', '--to', 'kofi', '--json']))['id'];
      expect((await qharny.run(['cancel', '$id'])).code, 0);
      expect((await kofi.run(['pull'])).code, ExitCode.notFound);
    });

    test('agent mode refuses --stdout and --reveal; a terminal allows it',
        () async {
      await qharny.run(['send', '.env.staging', '--to', 'kofi']);
      final agent = await kofi.run(['pull', '--stdout']);
      expect(agent.code, ExitCode.needsHuman);
      expect(agent.out, isNot(contains('sk_test')));
      final forced = await kofi.run(['pull', '--stdout'],
          tty: true, vars: {'ENVSHARE_AGENT': '1'});
      expect(forced.code, ExitCode.needsHuman);

      final human = await kofi.run(['pull', '--stdout'], tty: true);
      expect(human.code, 0, reason: '$human');
      expect(human.out, contains('STRIPE_KEY=sk_test_abc123'));
    });

    test('keys lists names only', () async {
      final r = await qharny.run(['keys', '.env.staging', '--json']);
      expect(jsonOf(r)['keys'], ['APP_NAME', 'DATABASE_URL', 'STRIPE_KEY']);
      expect(r.out, isNot(contains('sk_test')));
    });

    test('several recipients and devices all receive', () async {
      final kofiDesktop = await world.person('kofi').init(device: 'desktop');
      final ama = await world.person('ama').init();
      final r = await qharny.run(['send', '.env.staging', '--to', 'kofi,ama']);
      expect(r.code, 0, reason: '$r');
      for (final who in [kofi, kofiDesktop, ama]) {
        final pr = await who.run(['pull']);
        expect(pr.code, 0, reason: '${who.github}: $pr');
      }
    });
  });

  group('attacks', () {
    late Person qharny, kofi;
    setUp(() async {
      qharny = await world.person('qharny').init();
      kofi = await world.person('kofi').init();
      qharny.writeFile('.env', staging);
    });

    test('relay tampers with the envelope: pull fails verification', () async {
      final id =
          jsonOf(await qharny.run(['send', '.env', '--to', 'kofi', '--json']))[
              'id'] as String;
      world.relay.tamper(id, (t) {
        final j = jsonDecode(t) as Map<String, Object?>;
        j['label'] = 'evil';
        return jsonEncode(j);
      });
      final r = await kofi.run(['pull']);
      expect(r.code, ExitCode.verification, reason: '$r');
      expect(kofi.exists('.env'), isFalse);
    });

    test('relay injects its own device for kofi: it is ignored', () async {
      // The relay forges an attestation signed by an SSH key it controls.
      final evilKey = p.join(world.root.path, 'evil_key');
      await Process.run(
          'ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', evilKey]);
      final evil = await DeviceKeyPair.generate();
      final statement = AttestationStatement(
          github: 'kofi',
          device: 'laptop2',
          keys: evil.publicKeys,
          created: DateTime.now());
      final sig = await SshKeygen().sign(
          message: statement.toText(),
          keyPath: evilKey,
          namespace: AttestationStatement.namespace);
      final evilId = (await evil.fingerprint()).id;
      world.relay.injectDevice(evilId,
          Attestation(statementText: statement.toText(), sshSignature: sig));

      final r = await qharny.run(['send', '.env', '--to', 'kofi', '--json']);
      expect(r.code, 0, reason: '$r');
      expect(r.err, contains('Ignored device $evilId'));
      final stored = world.relay.messages.values.single.envelope;
      expect(stored.recipients.map((e) => e.device), isNot(contains(evilId)));
      expect(stored.recipients, hasLength(1));
    });

    test('replayed message is rejected', () async {
      world.relay.keepAfterAck = true;
      final id = jsonOf(
          await qharny.run(['send', '.env', '--to', 'kofi', '--json']))['id'];
      expect((await kofi.run(['pull', '$id'])).code, 0);
      final again = await kofi.run(['pull', '$id', '--overwrite']);
      expect(again.code, ExitCode.verification, reason: '$again');
      expect(again.err, contains('replay'));
    });

    test('a new device after the first exchange needs a person to confirm',
        () async {
      expect((await qharny.run(['send', '.env', '--to', 'kofi'])).code, 0);
      await world.person('kofi').init(device: 'new-laptop');

      final agent = await qharny.run(['send', '.env', '--to', 'kofi', '--yes']);
      expect(agent.code, ExitCode.needsHuman,
          reason: '--yes does not count in agent mode');
      expect(agent.err, contains('New device for kofi'));

      final declined = await qharny.run(['send', '.env', '--to', 'kofi'],
          tty: true, answers: ['n']);
      expect(declined.code, ExitCode.usage);

      final ok = await qharny.run(['send', '.env', '--to', 'kofi'],
          tty: true, answers: ['y']);
      expect(ok.code, 0, reason: '$ok');
      // Now pinned: no more questions.
      final quiet = await qharny.run(['send', '.env', '--to', 'kofi']);
      expect(quiet.code, 0, reason: '$quiet');
    });

    test('known_keys.json edited outside envshare is detected', () async {
      await qharny.run(['send', '.env', '--to', 'kofi']);
      final f = File(p.join(qharny.configDir, 'known_keys.json'));
      f.writeAsStringSync(
          f.readAsStringSync().replaceFirst('"laptop"', '"laptop "'));
      final r = await qharny.run(['send', '.env', '--to', 'kofi']);
      expect(r.code, ExitCode.verification);
      expect(r.err, contains('changed outside envshare'));
    });
  });

  group('people without SSH keys on GitHub', () {
    test('sending needs a fingerprint check, then works', () async {
      final qharny = await world.person('qharny').init();
      final ama = await world.person('ama', onGithub: false).init();
      qharny.writeFile('.env', staging);

      final blocked =
          await qharny.run(['send', '.env', '--to', 'ama', '--json']);
      expect(blocked.code, ExitCode.needsHuman);
      final hint = (jsonOf(blocked)['error'] as Map)['hint'] as String;
      expect(hint, contains('envshare trust ama --fingerprint'));

      final fp =
          jsonOf(await ama.run(['whoami', '--json']))['fingerprint'] as String;
      expect((await qharny.run(['trust', 'ama', '--fingerprint', fp])).code,
          ExitCode.needsHuman,
          reason: 'agents cannot trust');
      final wrong = await qharny.run(
          ['trust', 'ama', '--fingerprint', '0000-0000-0000-0000-0000'],
          tty: true);
      expect(wrong.code, ExitCode.verification);
      final trusted =
          await qharny.run(['trust', 'ama', '--fingerprint', fp], tty: true);
      expect(trusted.code, 0, reason: '$trusted');

      expect((await qharny.run(['send', '.env', '--to', 'ama'])).code, 0);
      // ama receives from a verified sender without questions.
      expect((await ama.run(['pull'])).code, 0);
    });
  });

  group('devices', () {
    test('a revoked device stops receiving', () async {
      final qharny = await world.person('qharny').init();
      final kofi = await world.person('kofi').init();
      final kofiOld = await world.person('kofi').init(device: 'old');
      qharny.writeFile('.env', staging);

      final list = jsonOf(await kofi.run(['device', 'list', '--json']));
      expect((list['devices'] as List), hasLength(2));

      expect((await kofi.run(['device', 'revoke', 'old'])).code,
          ExitCode.needsHuman);
      final r = await kofi.run(['device', 'revoke', 'old'],
          tty: true, answers: ['y']);
      expect(r.code, 0, reason: '$r');

      final sent = await qharny.run(['send', '.env', '--to', 'kofi']);
      expect(sent.code, 0, reason: '$sent');
      expect(
          world.relay.messages.values.single.envelope.recipients, hasLength(1));
      expect((await kofiOld.run(['inbox', '--json'])).out,
          contains('"messages": []'));
      expect((await kofi.run(['pull'])).code, 0);
    });
  });

  group('errors', () {
    test('no relay configured', () async {
      final q = await world.person('qharny');
      final r = await q.run(['init', '--github', 'qharny', '--no-passphrase'],
          vars: {'ENVSHARE_RELAY': ''});
      expect(r.code, ExitCode.usage);
      expect(r.err, contains('No relay is configured'));
    });

    test('commands before init explain what to do', () async {
      final q = await world.person('qharny');
      final r = await q.run(['inbox', '--json']);
      expect(r.code, ExitCode.usage);
      expect((jsonOf(r)['error'] as Map)['hint'], contains('envshare init'));
    });

    test('unknown recipient', () async {
      final q = await world.person('qharny').init();
      q.writeFile('.env', staging);
      final r = await q.run(['send', '.env', '--to', 'nobody-here']);
      expect(r.code, ExitCode.notFound);
    });

    test('relay unreachable is a network error', () async {
      final q = await world.person('qharny').init();
      final r = await q
          .run(['inbox'], vars: {'ENVSHARE_RELAY': 'http://127.0.0.1:9'});
      expect(r.code, ExitCode.network, reason: '$r');
    });
  });
}
