// Teams: `envshare team` and `send --to team:<name>`.
import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support/world.dart';

Map<String, Object?> jsonOf(CliResult r) =>
    jsonDecode(r.out) as Map<String, Object?>;

const dotenv = 'API_URL=https://api.example.com\nAPI_KEY=k_123\n';

void main() {
  late World world;
  late Person qharny;

  setUp(() async {
    world = await World.create();
    qharny = await world.person('qharny').init();
    qharny.writeFile('.env', dotenv);
  });
  tearDown(() async => world.dispose());

  /// `envshare team <args>` as a person at a terminal.
  Future<CliResult> team(List<String> args,
          {List<String> answers = const []}) =>
      qharny.run(['team', ...args], tty: true, answers: answers);

  Future<Map<String, Object?>> teams() async =>
      jsonOf(await qharny.run(['team', 'list', '--json']))['teams']
          as Map<String, Object?>;

  File teamsFile() => File(p.join(qharny.configDir, 'teams.json'));

  group('team add, list, remove, delete', () {
    setUp(() async {
      await world.person('kofi').init();
      await world.person('ama').init();
    });

    test('add creates a team; list shows it sorted', () async {
      final r = await team(['add', 'Backend', 'kofi,AMA']);
      expect(r.code, 0, reason: '$r');
      expect(r.out, contains('Added'));
      expect(r.out, contains('to backend (2 members)'));
      expect(await teams(), {
        'backend': ['ama', 'kofi'],
      });

      final human = await qharny.run(['team', 'list']);
      expect(human.out.trim(), 'backend  ama, kofi');
      final one = await qharny.run(['team', 'list', 'backend']);
      expect(one.out.trim().split('\n'), ['ama', 'kofi']);
      final oneJson =
          jsonOf(await qharny.run(['team', 'list', 'backend', '--json']));
      expect(oneJson, {
        'team': 'backend',
        'members': ['ama', 'kofi'],
      });

      final mode = FileStat.statSync(teamsFile().path).mode & 0x1ff;
      expect(mode.toRadixString(8), '600');
    });

    test('adding someone twice is a warning, not an error', () async {
      await team(['add', 'backend', 'kofi']);
      final r = await team(['add', 'backend', 'kofi', 'ama', '--json']);
      expect(r.code, 0, reason: '$r');
      expect(r.err, contains('kofi is already in backend'));
      expect(jsonOf(r)['added'], ['ama']);
      expect(jsonOf(r)['members'], ['ama', 'kofi']);
    });

    test('list with no teams says how to make one', () async {
      final r = await qharny.run(['team', 'list']);
      expect(r.code, 0);
      expect(r.out, contains('No teams yet'));
      expect(await teams(), isEmpty);
    });

    test('a GitHub user that does not exist is refused', () async {
      final r = await team(['add', 'backend', 'kofi', 'nobody-here']);
      expect(r.code, ExitCode.notFound, reason: '$r');
      expect(r.err, contains('nobody-here'));
      expect(teamsFile().existsSync(), isFalse);
    });

    test('someone with no SSH key on GitHub is added with a warning', () async {
      await world.person('nokeys', onGithub: false);
      final r = await team(['add', 'backend', 'nokeys']);
      expect(r.code, 0, reason: '$r');
      expect(r.err, contains('nokeys has no SSH key on GitHub'));
    });

    test('bad team names are usage errors', () async {
      for (final name in ['-x', 'a b', 'x' * 40, '']) {
        final r = await team(['add', name, 'kofi']);
        expect(r.code, ExitCode.usage, reason: name);
      }
      expect((await team(['add', 'backend'])).code, ExitCode.usage);
    });

    test('remove takes people out; an empty team is deleted', () async {
      await team(['add', 'backend', 'kofi', 'ama']);
      final r = await team(['remove', 'backend', 'kofi', 'ghost']);
      expect(r.code, 0, reason: '$r');
      expect(r.err, contains('ghost is not in backend'));
      expect(await teams(), {
        'backend': ['ama'],
      });

      final last = await team(['remove', 'backend', 'ama', '--json']);
      expect(jsonOf(last)['deleted'], isTrue);
      expect(await teams(), isEmpty);
    });

    test('remove: unknown team or non-member is not found', () async {
      expect((await team(['remove', 'nope', 'kofi'])).code, ExitCode.notFound);
      await team(['add', 'backend', 'kofi']);
      expect(
          (await team(['remove', 'backend', 'ama'])).code, ExitCode.notFound);
      expect(await teams(), {
        'backend': ['kofi'],
      });
    });

    test('delete asks first', () async {
      await team(['add', 'backend', 'kofi']);
      expect((await team(['delete', 'backend'], answers: ['n'])).code,
          ExitCode.usage);
      expect(await teams(), isNotEmpty);
      final r = await team(['delete', 'backend'], answers: ['y']);
      expect(r.code, 0, reason: '$r');
      expect(await teams(), isEmpty);
      expect((await team(['delete', 'backend'])).code, ExitCode.notFound);
    });

    test('list of an unknown team is not found', () async {
      expect(
          (await qharny.run(['team', 'list', 'nope'])).code, ExitCode.notFound);
    });
  });

  group('agents', () {
    setUp(() async => world.person('kofi').init());

    test('cannot change teams, but can read them', () async {
      for (final args in [
        ['team', 'add', 'backend', 'kofi'],
        ['team', 'remove', 'backend', 'kofi'],
        ['team', 'delete', 'backend'],
      ]) {
        final r = await qharny.run([...args, '--yes']);
        expect(r.code, ExitCode.needsHuman, reason: '$args');
        expect(r.err, contains('changes who your secrets go to'));
      }
      await team(['add', 'backend', 'kofi']);
      final r = await qharny.run(['team', 'list', '--json']);
      expect(r.code, 0);
    });

    test('a team edited outside envshare is refused', () async {
      await team(['add', 'backend', 'kofi']);
      final j = jsonDecode(teamsFile().readAsStringSync()) as Map;
      ((j['teams'] as Map)['backend'] as List).add('mallory');
      teamsFile().writeAsStringSync(jsonEncode(j));

      final list = await qharny.run(['team', 'list']);
      expect(list.code, ExitCode.verification);
      expect(list.err, contains('teams.json was changed outside envshare'));
      final sent = await qharny.send(['.env', '--to', 'team:backend']);
      expect(sent.code, ExitCode.verification);
      expect(world.relay.messages, isEmpty);

      teamsFile().writeAsStringSync('not json');
      expect((await qharny.run(['team', 'list'])).code, ExitCode.verification);
    });

    test('the new-recipient guard still applies to team members', () async {
      await team(['add', 'backend', 'kofi']);
      final stopped =
          await qharny.send(['.env', '--to', 'team:backend'], tty: false);
      expect(stopped.code, ExitCode.needsHuman, reason: '$stopped');
      expect(stopped.err, contains('kofi has never received secrets from you'));
      expect(world.relay.messages, isEmpty);

      // Once the person has sent to kofi, the agent may too.
      expect((await qharny.send(['.env', '--to', 'kofi'])).code, 0);
      final sent =
          await qharny.send(['.env', '--to', 'team:backend'], tty: false);
      expect(sent.code, 0, reason: '$sent');
    });
  });

  group('send --to team:<name>', () {
    late Person kofi;
    late Person ama;

    setUp(() async {
      kofi = await world.person('kofi').init();
      ama = await world.person('ama').init();
      await team(['add', 'backend', 'kofi', 'ama', 'qharny']);
    });

    test('reaches every member except yourself', () async {
      final r = await qharny.send(['.env', '--to', 'team:backend', '--json']);
      expect(r.code, 0, reason: '$r');
      expect(r.err, contains('team:backend → ama, kofi'));
      final j = jsonOf(r);
      expect(j['teams'], {
        'backend': ['ama', 'kofi'],
      });
      expect((j['recipients'] as List).map((u) => (u as Map)['github']),
          ['ama', 'kofi']);

      for (final who in [kofi, ama]) {
        final pulled = await who.run(['pull', '--json']);
        expect(pulled.code, 0, reason: '$pulled');
        expect(who.readFile('.env'), contains('API_KEY=k_123'));
      }
      expect(
          (await qharny.run(['inbox', '--json'])).out, isNot(contains('"id"')));
    });

    test('mixes with usernames and other teams without duplicates', () async {
      await world.person('esi').init();
      await team(['add', 'ops', 'kofi', 'esi']);
      final r = await qharny.send(
          ['.env', '--to', 'team:backend,esi', '--to', 'TEAM:ops', '--json']);
      expect(r.code, 0, reason: '$r');
      expect((jsonOf(r)['recipients'] as List).map((u) => (u as Map)['github']),
          ['ama', 'kofi', 'esi']);
      expect((jsonOf(r)['teams'] as Map).keys, ['backend', 'ops']);
    });

    test('dry run shows the expansion', () async {
      final r = await qharny
          .send(['.env', '--to', 'team:backend', '--dry-run', '--json']);
      expect(r.code, 0, reason: '$r');
      expect(jsonOf(r)['teams'], {
        'backend': ['ama', 'kofi'],
      });
      expect(world.relay.messages, isEmpty);
    });

    test('an unknown team is not found', () async {
      final r = await qharny.send(['.env', '--to', 'team:frontend']);
      expect(r.code, ExitCode.notFound);
      expect(r.err, contains('You have no team "frontend"'));
    });

    test('a team of only yourself is a usage error', () async {
      await team(['add', 'solo', 'qharny']);
      final r = await qharny.send(['.env', '--to', 'team:solo']);
      expect(r.code, ExitCode.usage);
      expect(r.err, contains('nobody in it but you'));
    });
  });
}
