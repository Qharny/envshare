import 'dart:io';

import 'package:envshare_relay/envshare_relay.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

const key =
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';

void main() {
  test('parses keys; unknown users are null, not an error', () async {
    final gh = HttpGithubKeys(MockClient((req) async => switch (req.url.path) {
          '/kofi.keys' => http.Response('$key\n', 200),
          _ => http.Response('Not Found', 404),
        }));
    expect((await gh.keysFor('KOFI'))!.single.type, 'ssh-ed25519');
    expect(await gh.keysFor('ghost'), isNull);
  });

  test('caches answers, including "no such user", for the TTL', () async {
    var calls = 0;
    final gh = HttpGithubKeys(MockClient((_) async {
      calls++;
      return http.Response('Not Found', 404);
    }));
    await gh.keysFor('ghost');
    await gh.keysFor('ghost');
    expect(calls, 1);

    final noCache = HttpGithubKeys(
      MockClient((_) async {
        calls++;
        return http.Response(key, 200);
      }),
      ttl: Duration.zero,
    );
    await noCache.keysFor('kofi');
    await noCache.keysFor('kofi');
    expect(calls, 3);
  });

  for (final (what, client) in [
    ('5xx', MockClient((_) async => http.Response('oops', 502))),
    ('rate limit', MockClient((_) async => http.Response('slow down', 429))),
    ('network', MockClient((_) async => throw const SocketException('down'))),
  ]) {
    test('$what: GithubUnavailable, so the relay answers 503', () async {
      expect(() => HttpGithubKeys(client).keysFor('kofi'),
          throwsA(isA<GithubUnavailable>()));
    });
  }

  test('SshVerifier refuses with no keys, without running ssh-keygen',
      () async {
    final ok = await SshVerifier(executable: '/nonexistent/ssh-keygen').verify(
      username: 'kofi',
      keys: const [],
      namespace: 'envshare-key-v1',
      signature: 'x',
      message: 'y',
    );
    expect(ok, isFalse);
  });
}
