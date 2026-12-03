import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_cli/src/services/stores.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support.dart';

Matcher exits(int code) =>
    throwsA(isA<CliException>().having((e) => e.exitCode, 'exitCode', code));

Future<StoredIdentity> identityFor(DeviceKeyPair keys,
    {String? passphrase}) async {
  final st = AttestationStatement(
      github: 'qharny',
      device: 'laptop',
      keys: keys.publicKeys,
      created: DateTime.now());
  return StoredIdentity(
    github: 'qharny',
    deviceName: 'laptop',
    attestation: Attestation(
      statementText: st.toText(),
      sshSignature:
          '-----BEGIN SSH SIGNATURE-----\nAA==\n-----END SSH SIGNATURE-----\n',
    ),
    keyFileText: await KeyFile.seal(
      utf8.encode(jsonEncode(keys.toJson())),
      passphrase: passphrase,
      params: const Argon2Params(memoryKiB: 64, iterations: 1, parallelism: 1),
    ),
  );
}

void main() {
  late Directory dir;
  setUp(() async => dir = await tempDir());
  tearDown(() async => dir.delete(recursive: true));

  group('ConfigStore', () {
    test('round trip', () async {
      final c = ConfigStore(unitEnv(dir.path));
      expect(c.read(), isEmpty);
      await c.set('relay', 'https://relay.example.com');
      await c.set('expiry', '8h');
      expect(c.read(), {'relay': 'https://relay.example.com', 'expiry': '8h'});
    });

    test('relay must be https, except on localhost', () async {
      final c = ConfigStore(unitEnv(dir.path));
      await c.set('relay', 'http://localhost:8080');
      await c.set('relay', 'http://127.0.0.1:8080');
      for (final bad in [
        'http://relay.example.com',
        'ftp://x',
        'not a url',
        ''
      ]) {
        expect(() => c.set('relay', bad), exits(ExitCode.usage), reason: bad);
      }
    });

    test('unknown keys and bad durations are refused', () async {
      final c = ConfigStore(unitEnv(dir.path));
      expect(() => c.set('colour', 'blue'), exits(ExitCode.usage));
      expect(() => c.set('expiry', 'soon'), exits(ExitCode.usage));
    });
  });

  group('IdentityStore', () {
    test('missing identity explains how to create one', () {
      expect(
        () => IdentityStore(unitEnv(dir.path)).load(),
        throwsA(isA<CliException>()
            .having((e) => e.hint, 'hint', contains('envshare init'))),
      );
    });

    test('saved with mode 600 and loads back', () async {
      final store = IdentityStore(unitEnv(dir.path));
      final keys = await DeviceKeyPair.generate();
      await store.save(await identityFor(keys));
      final mode = FileStat.statSync(store.path).mode & 0x1ff;
      expect(mode.toRadixString(8), '600');
      final loaded = store.load();
      expect(loaded.publicKeys.sameAs(keys.publicKeys), isTrue);
      expect(loaded.needsPassphrase, isFalse);
      final opened = await store.unlock(loaded);
      expect(opened.publicKeys.sameAs(keys.publicKeys), isTrue);
    });

    test('a damaged file is a clear error', () async {
      final store = IdentityStore(unitEnv(dir.path));
      await File(store.path).writeAsString('{"v": 1, "github": 5}');
      expect(() => store.load(), exits(ExitCode.usage));
    });

    test('passphrase: three wrong tries, then a refusal', () async {
      final env = unitEnv(dir.path, interactive: true);
      final store = IdentityStore(env);
      final id = await identityFor(await DeviceKeyPair.generate(),
          passphrase: 'right one');
      (env.terminal as FakeTerminal).answers.addAll(['a', 'b', 'c']);
      expect(() => store.unlockFull(id), exits(ExitCode.usage));
    });

    test('passphrase: right on the second try', () async {
      final env = unitEnv(dir.path, interactive: true);
      final id = await identityFor(await DeviceKeyPair.generate(),
          passphrase: 'right one');
      (env.terminal as FakeTerminal).answers.addAll(['wrong', 'right one']);
      final keys = await IdentityStore(env).unlockFull(id);
      expect(keys.publicKeys.sameAs(id.publicKeys), isTrue);
    });

    test('a locked identity never prompts in agent mode', () async {
      final env = unitEnv(dir.path);
      final id = await identityFor(await DeviceKeyPair.generate(),
          passphrase: 'pw-pw-pw');
      expect(() => IdentityStore(env).unlock(id), exits(ExitCode.needsHuman));
      expect((env.terminal as FakeTerminal).prompts, isEmpty);
    });

    test('keys that do not match the attestation are refused', () async {
      final store = IdentityStore(unitEnv(dir.path));
      final id = await identityFor(await DeviceKeyPair.generate());
      final other = await identityFor(await DeviceKeyPair.generate());
      final mixed = StoredIdentity(
        github: id.github,
        deviceName: id.deviceName,
        attestation: id.attestation,
        keyFileText: other.keyFileText,
      );
      expect(() => store.unlock(mixed), exits(ExitCode.verification));
    });
  });

  group('KnownKeys', () {
    late DeviceKeyPair me;
    late StoredIdentity identity;
    setUp(() async {
      me = await DeviceKeyPair.generate();
      identity = await identityFor(me);
    });

    PinnedDevice pin(PublicDeviceKeys k) => PinnedDevice(
        name: 'laptop',
        keys: k,
        source: PinSource.github,
        pinned: DateTime.utc(2026, 12, 3));

    test('pins survive a save and load; dirty tracks real changes', () async {
      final env = unitEnv(dir.path);
      final kofi = (await DeviceKeyPair.generate()).publicKeys;
      final known = await KnownKeys.load(env, identity);
      expect(known.dirty, isFalse);
      known.pinAll('kofi', {'K1': pin(kofi)});
      expect(known.dirty, isTrue);
      await known.save(me);

      final again = await KnownKeys.load(env, identity);
      expect(again.devicesOf('kofi')['K1']!.keys.sameAs(kofi), isTrue);
      again.pinAll('kofi', {'K1': pin(kofi)});
      expect(again.dirty, isFalse, reason: 'same keys: nothing to save');
    });

    test('edits outside envshare are detected', () async {
      final env = unitEnv(dir.path);
      final known = await KnownKeys.load(env, identity);
      known.pinAll(
          'kofi', {'K1': pin((await DeviceKeyPair.generate()).publicKeys)});
      await known.save(me);
      final f = File(p.join(dir.path, 'known_keys.json'));
      final j = jsonDecode(f.readAsStringSync()) as Map<String, Object?>;
      (j['users'] as Map)['mallory'] = {};
      f.writeAsStringSync(jsonEncode(j));
      expect(() => KnownKeys.load(env, identity), exits(ExitCode.verification));
    });

    test('a file signed by another device is refused', () async {
      final env = unitEnv(dir.path);
      final known = await KnownKeys.load(env, identity);
      known.pinAll(
          'kofi', {'K1': pin((await DeviceKeyPair.generate()).publicKeys)});
      await known.save(await DeviceKeyPair.generate());
      expect(() => KnownKeys.load(env, identity), exits(ExitCode.verification));
    });
  });

  group('signed files', () {
    late DeviceKeyPair me;
    late StoredIdentity identity;
    setUp(() async {
      me = await DeviceKeyPair.generate();
      identity = await identityFor(me);
    });

    for (final name in ['known_keys.json', 'teams.json']) {
      test(
          '$name with a malformed or missing signature is a verification '
          'error', () async {
        final env = unitEnv(dir.path);
        final f = File(p.join(dir.path, name));
        for (final sig in ['!', 'not base64 at all', 42, null]) {
          f.writeAsStringSync(jsonEncode({
            'v': 1,
            name == 'teams.json' ? 'teams' : 'users': {},
            if (sig != null) 'sig': sig,
          }));
          final load = name == 'teams.json'
              ? () => Teams.load(env, identity)
              : () => KnownKeys.load(env, identity);
          expect(load, exits(ExitCode.verification), reason: '$sig');
        }
      });
    }
  });

  group('Teams', () {
    late DeviceKeyPair me;
    late StoredIdentity identity;
    setUp(() async {
      me = await DeviceKeyPair.generate();
      identity = await identityFor(me);
    });

    test('a save survives a load; members stay sorted and unique', () async {
      final env = unitEnv(dir.path);
      final teams = await Teams.load(env, identity);
      expect(teams.add('backend', ['kofi', 'ama', 'kofi']), ['kofi', 'ama']);
      await teams.save(me);
      final again = await Teams.load(env, identity);
      expect(again.all, {
        'backend': ['ama', 'kofi'],
      });
      expect(again.remove('backend', ['ama', 'esi']), ['ama']);
      expect(again.remove('nope', ['ama']), isEmpty);
      expect(again.delete('backend'), isTrue);
      expect(again.delete('backend'), isFalse);
    });

    test('a save over a file changed since loading is refused', () async {
      final env = unitEnv(dir.path);
      final seed = await Teams.load(env, identity);
      seed.add('backend', ['ama', 'kofi']);
      await seed.save(me);

      // `team add backend esi` loads, then waits (passphrase, GitHub)...
      final slow = await Teams.load(env, identity);
      slow.add('backend', ['esi']);
      // ...while `team remove backend kofi` finishes.
      final fast = await Teams.load(env, identity);
      fast.remove('backend', ['kofi']);
      await fast.save(me);

      expect(() => slow.save(me), exits(ExitCode.usage));
      expect((await Teams.load(env, identity)).members('backend'), ['ama'],
          reason: 'kofi stays removed');
    });

    test('a save waits for another process saving, then re-checks', () async {
      final env = unitEnv(dir.path);
      final seed = await Teams.load(env, identity);
      seed.add('backend', ['ama', 'kofi']);
      await seed.save(me);
      final mine = await Teams.load(env, identity);
      mine.add('backend', ['esi']);

      final path = p.join(dir.path, 'teams.json');
      final other = await Process.start(Platform.resolvedExecutable,
          ['run', 'test/fixtures/hold_teams_lock.dart', path]);
      final lines =
          other.stdout.transform(utf8.decoder).transform(const LineSplitter());
      final out = StreamIterator(lines);
      expect(await out.moveNext(), isTrue);
      expect(out.current, 'locked');

      // The other process passed its check and holds the lock: our save
      // must wait for it rather than check the file now.
      var done = false;
      final saving = mine.save(me).whenComplete(() => done = true);
      await Future<void>.delayed(const Duration(milliseconds: 500));
      expect(done, isFalse, reason: 'waits for the lock');

      other.stdin.writeln('go');
      await other.stdin.flush();
      await expectLater(saving, exits(ExitCode.usage));
      expect(await other.exitCode, 0);
      expect(File(path).readAsStringSync(), contains('by another process'));
    }, testOn: 'linux || mac-os', timeout: const Timeout(Duration(minutes: 1)));

    test('a team file created meanwhile is not overwritten', () async {
      final env = unitEnv(dir.path);
      final first = await Teams.load(env, identity);
      final second = await Teams.load(env, identity);
      first.add('ops', ['esi']);
      await first.save(me);
      second.add('backend', ['kofi']);
      expect(() => second.save(me), exits(ExitCode.usage));
    });

    test('names are normalised and checked', () {
      expect(Teams.normalizeName(' Backend '), 'backend');
      expect(Teams.normalizeName('a.b_c-1'), 'a.b_c-1');
      for (final bad in ['', '-x', '.x', 'a b', 'a/b', 'x' * 40]) {
        expect(() => Teams.normalizeName(bad), exits(ExitCode.usage),
            reason: bad);
      }
    });
  });

  group('SeenMessages', () {
    test('remembers ids until they expire', () async {
      var now = DateTime.utc(2026, 12, 3, 9);
      final env = unitEnv(dir.path, clock: () => now);
      final seen = SeenMessages(env);
      await seen.add('A', now.add(const Duration(hours: 1)));
      expect(seen.contains('A'), isTrue);
      expect(seen.contains('B'), isFalse);
      now = now.add(const Duration(hours: 2));
      await seen.add('B', now.add(const Duration(hours: 1)));
      expect(seen.contains('A'), isFalse, reason: 'expired ids are pruned');
      expect(seen.contains('B'), isTrue);
    });
  });

  group('PendingApprovals', () {
    test('add, list, get, remove; ids are 8 hex digits', () async {
      final env = unitEnv(dir.path);
      final pending = PendingApprovals(env);
      final id = await pending.add(
          label: '.env', users: ['kofi'], reason: 'first send');
      expect(id, matches(RegExp(r'^[0-9A-F]{8}$')));
      expect(pending.get(id.toLowerCase())!['users'], ['kofi']);
      expect(pending.list().keys, [id]);
      await pending.remove(id);
      expect(pending.get(id), isNull);
    });

    test('expire after an hour', () async {
      var now = DateTime.utc(2026, 12, 3, 9);
      final env = unitEnv(dir.path, clock: () => now);
      final pending = PendingApprovals(env);
      final id = await pending.add(label: '.env', users: ['kofi'], reason: 'x');
      now = now.add(const Duration(minutes: 61));
      expect(pending.get(id), isNull);
    });

    test('a corrupt file reads as empty', () async {
      final env = unitEnv(dir.path);
      await File(p.join(dir.path, 'approvals.json')).writeAsString('{oops');
      expect(PendingApprovals(env).list(), isEmpty);
    });
  });
}
