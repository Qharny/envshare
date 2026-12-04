// Command output and edge cases the end-to-end flows do not reach:
// human-readable output, offline and misconfigured setups, device names.
import 'dart:convert';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:test/test.dart';

import 'support/world.dart';

Map<String, Object?> jsonOf(CliResult r) =>
    jsonDecode(r.out) as Map<String, Object?>;

void main() {
  late World world;
  setUp(() async => world = await World.create());
  tearDown(() async => world.dispose());

  group('whoami', () {
    test('human output names the user, device, fingerprint and status',
        () async {
      final q = await world.person('qharny').init();
      final r = await q.run(['whoami']);
      expect(r.code, 0);
      expect(r.out, contains('qharny'));
      expect(r.out, contains('device "laptop"'));
      expect(r.out, contains('verified via GitHub SSH key'));
      expect(
          r.out, matches(RegExp(r'fingerprint ([0-9A-F]{4}-){4}[0-9A-F]{4}')));
    });

    test('offline: still shows who you are, with status unknown', () async {
      final q = await world.person('qharny').init();
      final r = await q.run(['whoami', '--json'],
          vars: {'ENVSHARE_RELAY': 'http://127.0.0.1:9'});
      expect(r.code, 0, reason: '$r');
      expect(jsonOf(r)['status'], 'unknown');
      expect(r.err, contains('Could not reach the relay'));
    });

    test('a revoked device says so', () async {
      final q = await world.person('qharny').init();
      await world.person('qharny').init(device: 'desktop');
      expect(
          (await q.run(['device', 'revoke', 'laptop'],
                  tty: true, answers: ['y']))
              .code,
          0);
      // The relay keeps listing it; the client honours the revocation.
      expect(jsonOf(await q.run(['whoami', '--json']))['status'], 'revoked');
    });
  });

  group('keys', () {
    test('lists names one per line and reports problems by line', () async {
      final q = await world.person('qharny');
      q.writeFile('.env', 'A=1\nB=\nnot valid\nC=changeme\n');
      final r = await q.run(['keys', '.env']);
      expect(r.code, 0);
      expect(r.out.trim().split('\n'), ['A', 'B', 'C']);
      expect(r.err, contains('.env:2 B is empty'));
      expect(r.err, contains('.env:3 expected NAME=value'));
      expect(r.err, contains('.env:4 C looks like a placeholder'));
      final j = jsonOf(await q.run(['keys', '.env', '--json']));
      expect((j['issues'] as List).map((i) => (i as Map)['severity']),
          ['warning', 'error', 'warning']);
    });

    test('a missing file is a usage error', () async {
      final q = await world.person('qharny');
      expect((await q.run(['keys', 'nope.env'])).code, ExitCode.usage);
    });
  });

  group('devices', () {
    test('list marks this device', () async {
      final q = await world.person('qharny').init();
      await world.person('qharny').init(device: 'desktop');
      final r = await q.run(['device', 'list']);
      expect(r.code, 0);
      final lines = r.out.trim().split('\n');
      expect(lines.where((l) => l.startsWith('*')).single, contains('laptop'));
      expect(lines.where((l) => l.contains('desktop')).single, startsWith(' '));
    });

    test('revoke by fingerprint, unknown names, shared names', () async {
      final q = await world.person('qharny').init();
      final second = await world.person('qharny').init(device: 'twin');
      final third = await world.person('qharny').init(device: 'twin');

      expect((await q.run(['device', 'revoke', 'nothing'], tty: true)).code,
          ExitCode.notFound);

      final ambiguous = await q.run(['device', 'revoke', 'twin'], tty: true);
      expect(ambiguous.code, ExitCode.usage);
      expect(ambiguous.err, contains('use the fingerprint'));

      final fp = jsonOf(await second.run(['whoami', '--json']))['fingerprint']
          as String;
      final r =
          await q.run(['device', 'revoke', fp], tty: true, answers: ['y']);
      expect(r.code, 0, reason: '$r');
      final left = jsonOf(await q.run(['device', 'list', '--json']));
      expect((left['devices'] as List).map((d) => (d as Map)['fingerprint']),
          isNot(contains(fp)));
      expect((left['devices'] as List), hasLength(2));
      expect((await third.run(['whoami', '--json'])).code, 0);
    });

    test('revoking the device in use warns first; declining changes nothing',
        () async {
      final q = await world.person('qharny').init();
      final r = await q.run(['device', 'revoke', 'laptop'],
          tty: true, answers: ['n']);
      expect(r.code, ExitCode.usage);
      expect(r.err, contains('This is the device you are using'));
      expect(world.relay.revocations, isEmpty);
    });
  });

  group('doctor', () {
    test('human output, one line per check', () async {
      final q = await world.person('qharny').init();
      final r = await q.run(['doctor']);
      expect(r.code, 0, reason: '$r');
      for (final check in [
        'cli_version',
        'openssh',
        'identity',
        'github_keys',
        'relay',
        'registration'
      ]) {
        expect(r.out, contains(check));
      }
      expect(r.out, contains('✓'));
    });

    test('before init and without a relay: failures, exit 2', () async {
      final q = await world.person('qharny');
      final r = await q.run(['doctor', '--json'], vars: {'ENVSHARE_RELAY': ''});
      expect(r.code, ExitCode.usage);
      final checks = {
        for (final c
            in (jsonOf(r)['checks'] as List).cast<Map<String, Object?>>())
          c['check']: c['status'],
      };
      expect(checks['identity'], 'fail');
      expect(checks['relay'], 'fail');
    });

    test('no SSH keys on GitHub is a warning, not a failure', () async {
      final ama = await world.person('ama', onGithub: false).init();
      final r = await ama.run(['doctor', '--json']);
      expect(r.code, 0, reason: '$r');
      final checks = {
        for (final c
            in (jsonOf(r)['checks'] as List).cast<Map<String, Object?>>())
          c['check']: c['status'],
      };
      expect(checks['github_keys'], 'warn');
    });

    test('a relay that cannot be reached fails the relay check', () async {
      final q = await world.person('qharny').init();
      final r = await q.run(['doctor', '--json'],
          vars: {'ENVSHARE_RELAY': 'http://127.0.0.1:9'});
      expect(r.code, ExitCode.usage);
      expect(r.out, contains('"relay"'));
    });
  });

  group('config', () {
    test('set and get', () async {
      final q = await world.person('qharny');
      expect((await q.run(['config', 'set', 'expiry', '8h'])).code, 0);
      expect(
          (await q.run(['config', 'set', 'relay', 'https://relay.example.com']))
              .code,
          0);
      expect((await q.run(['config', 'get', 'expiry'])).out.trim(), '8h');
      final all = await q.run(['config', 'get']);
      expect(all.out, contains('relay = https://relay.example.com'));
      expect(jsonOf(await q.run(['config', 'get', '--json']))['expiry'], '8h');
      expect((await q.run(['config', 'set', 'expiry'])).code, ExitCode.usage);
      expect(
          (await q.run(['config', 'set', 'relay', 'http://evil.example'])).code,
          ExitCode.usage);
    });

    test('the expiry setting is the default for send', () async {
      final q = await world.person('qharny').init();
      await world.person('kofi').init();
      await q.run(['config', 'set', 'expiry', '2h']);
      q.writeFile('.env', 'A=1\n');
      final r = await q.send(['.env', '--to', 'kofi', '--dry-run', '--json']);
      expect(jsonOf(r)['expires_in_seconds'], 7200);
    });
  });

  group('trust', () {
    test('without a fingerprint, someone with no GitHub keys is refused',
        () async {
      final q = await world.person('qharny').init();
      await world.person('ama', onGithub: false).init();
      final r = await q.run(['trust', 'ama'], tty: true);
      expect(r.code, ExitCode.usage);
      expect(r.err, contains('--fingerprint'));
    });
  });

  test('--version and unknown commands', () async {
    final q = await world.person('qharny');
    expect((await q.run(['--version'])).out.trim(), 'envshare $cliVersion');
    expect((await q.run(['frobnicate'])).code, ExitCode.usage);
    final j = await q.run(['frobnicate', '--json']);
    expect((jsonOf(j)['error'] as Map)['exit_code'], ExitCode.usage);
  });
}
