import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

const key =
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';

void main() {
  test('fetches github.com/<user>.keys directly and parses it', () async {
    final seen = <Uri>[];
    final keys = await HttpGithubKeys(MockClient((req) async {
      seen.add(req.url);
      return http.Response('$key\nnot a key\n', 200);
    })).keysFor('Kofi');
    expect(seen.single.toString(), 'https://github.com/kofi.keys');
    expect(keys.single.type, 'ssh-ed25519');
  });

  test('answers are cached per user', () async {
    var calls = 0;
    final source = HttpGithubKeys(MockClient((_) async {
      calls++;
      return http.Response(key, 200);
    }));
    await source.keysFor('kofi');
    await source.keysFor('KOFI');
    expect(calls, 1);
  });

  test('no keys is an empty list, not an error', () async {
    final keys =
        await HttpGithubKeys(MockClient((_) async => http.Response('', 200)))
            .keysFor('ama');
    expect(keys, isEmpty);
  });

  test('unknown user: exit code 5', () async {
    expect(
      () => HttpGithubKeys(
              MockClient((_) async => http.Response('Not Found', 404)))
          .keysFor('ghost'),
      throwsA(isA<CliException>()
          .having((e) => e.exitCode, 'exit', ExitCode.notFound)),
    );
  });

  for (final (what, client) in [
    ('server error', MockClient((_) async => http.Response('oops', 503))),
    (
      'socket error',
      MockClient((_) async => throw const SocketException('down'))
    ),
    (
      'client error',
      MockClient((_) async => throw http.ClientException('reset'))
    ),
  ]) {
    test('$what: exit code 4', () async {
      expect(
        () => HttpGithubKeys(client).keysFor('kofi'),
        throwsA(isA<CliException>()
            .having((e) => e.exitCode, 'exit', ExitCode.network)),
      );
    });
  }

  test('rejects invalid usernames before any request', () async {
    var calls = 0;
    final source = HttpGithubKeys(MockClient((_) async {
      calls++;
      return http.Response('', 200);
    }));
    expect(() => source.keysFor('../etc'), throwsA(anything));
    expect(calls, 0);
  });
}
