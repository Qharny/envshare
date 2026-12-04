import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_cli/src/services/key_agent.dart';
import 'package:envshare_cli/src/util.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support.dart';

void main() {
  group('exit codes from core errors', () {
    for (final (error, code) in [
      (const VerificationException('x'), ExitCode.verification),
      (const DecryptionException('x'), ExitCode.verification),
      (const ExpiredException('x'), ExitCode.notFound),
      (const NotARecipientException('x'), ExitCode.notFound),
      (const EnvshareFormatException('x'), ExitCode.usage),
      (const LimitException('x'), ExitCode.usage),
    ]) {
      test('${error.runtimeType} -> $code', () {
        expect(CliException.fromCore(error).exitCode, code);
      });
    }

    test('needsHuman puts the command in the hint', () {
      final e = CliException.needsHuman('locked', command: 'envshare unlock');
      expect(e.exitCode, 6);
      expect(e.hint, 'Run in your own terminal: envshare unlock');
    });
  });

  group('key agent signing policy', () {
    List<int> msg(String context) => utf8.encode('$context\nbody');

    test('allows envelopes and relay requests only', () {
      expect(
          KeyAgentProtocol.allowedToSign(msg(SigningContext.envelope)), isTrue);
      expect(
          KeyAgentProtocol.allowedToSign(msg(SigningContext.request)), isTrue);
      for (final refused in [
        SigningContext.knownKeys,
        SigningContext.teams,
        SigningContext.revocation,
        'envshare-key-v1',
        'envshare-envelope-v1x',
        '',
      ]) {
        expect(KeyAgentProtocol.allowedToSign(msg(refused)), isFalse,
            reason: refused);
      }
      expect(
          KeyAgentProtocol.allowedToSign(utf8.encode('envshare-envelope-v1')),
          isFalse,
          reason: 'no separator');
    });

    test('socket path limit', () {
      expect(KeyAgentProtocol.fits('/tmp/envshare-abc/agent.sock'), isTrue);
      expect(KeyAgentProtocol.fits('/${'x' * 120}/agent.sock'), isFalse);
    });
  });

  group('key agent location', () {
    late Directory dir;
    // Not tempDir(): TMPDIR can be long enough (macOS) to force the /tmp
    // fallback, which the first test must not hit.
    setUp(() async => dir = await Directory('/tmp').createTemp('es-'));
    tearDown(() async => dir.delete(recursive: true));

    test('short config dir: the socket lives there', () async {
      final loc = KeyAgentLocation(dir.path);
      expect(loc.find(), isNull);
      expect(await loc.allocate(), p.join(dir.path, 'agent.sock'));
    });

    test(
        'long config dir: a private /tmp directory, recorded in a pointer file',
        () async {
      final deep = p.join(dir.path, 'x' * 60, 'y' * 60);
      final loc = KeyAgentLocation(deep);
      final socket = await loc.allocate();
      expect(socket, startsWith('/tmp/envshare-'));
      expect(loc.find(), socket);
      final mode = FileStat.statSync(p.dirname(socket)).mode & 0x1ff;
      expect(mode.toRadixString(8), '700');
      await Directory(p.dirname(socket)).delete(recursive: true);
    });
  }, testOn: 'linux || mac-os');

  group('files', () {
    late Directory dir;
    setUp(() async => dir = await tempDir());
    tearDown(() async => dir.delete(recursive: true));

    test(
        'writePrivateFile: mode 600, replaces atomically, leaves no temp files',
        () async {
      final path = p.join(dir.path, 'sub', '.env');
      await writePrivateFile(path, 'A=1\n');
      await writePrivateFile(path, 'A=2\n');
      expect(File(path).readAsStringSync(), 'A=2\n');
      expect(permissionBits(path), '600');
      expect(
          Directory(p.dirname(path)).listSync().map((e) => p.basename(e.path)),
          ['.env']);
    }, testOn: 'linux || mac-os');

    test('permissionBits of a missing file is null', () {
      expect(permissionBits(p.join(dir.path, 'nope')), isNull);
    });
  });

  test('formatSize', () {
    expect(formatSize(512), '512 B');
    expect(formatSize(1536), '1.5 KB');
  });
}
