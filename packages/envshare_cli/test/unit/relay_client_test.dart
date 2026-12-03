import 'dart:convert';
import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';
import 'package:envshare_cli/src/services/relay_client.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

Matcher exits(int code) =>
    throwsA(isA<CliException>().having((e) => e.exitCode, 'exitCode', code));

void main() {
  late DeviceKeyPair keys;
  setUpAll(() async => keys = await DeviceKeyPair.generate());

  RelayClient client(
    Future<http.Response> Function(http.Request) handler, {
    String base = 'https://relay.example.com',
  }) =>
      RelayClient(Uri.parse(base), MockClient(handler), keys: keys);

  group('errors map to exit codes', () {
    for (final (status, code) in [
      (400, ExitCode.usage),
      (413, ExitCode.usage),
      (422, ExitCode.usage),
      (401, ExitCode.verification),
      (403, ExitCode.verification),
      (404, ExitCode.notFound),
      (410, ExitCode.notFound),
      (429, ExitCode.network),
      (500, ExitCode.network),
      (503, ExitCode.network),
    ]) {
      test('HTTP $status -> exit $code', () async {
        final c = client((_) async => http.Response(
            jsonEncode({
              'error': {'code': 'x', 'message': 'relay says no'}
            }),
            status));
        expect(() => c.inbox(), exits(code));
      });
    }

    test('the relay\'s message is shown', () async {
      final c = client((_) async => http.Response(
          '{"error":{"code":"x","message":"Unknown device ABC."}}', 401));
      expect(
        () => c.inbox(),
        throwsA(isA<CliException>().having(
            (e) => e.message, 'message', contains('Unknown device ABC.'))),
      );
    });

    test('a non-JSON error body still gives the status', () async {
      final c =
          client((_) async => http.Response('<html>bad gateway</html>', 502));
      expect(
        () => c.inbox(),
        throwsA(isA<CliException>()
            .having((e) => e.message, 'message', contains('502'))),
      );
    });

    test('connection failures are network errors', () async {
      final c = client((_) async => throw const SocketException('refused'));
      expect(() => c.inbox(), exits(ExitCode.network));
    });

    test('a malformed success response is a verification error', () async {
      final c = client((_) async => http.Response('not json', 200));
      expect(() => c.inbox(), exits(ExitCode.verification));
      final bad =
          client((_) async => http.Response('{"messages":[{"id":1}]}', 200));
      expect(() => bad.inbox(), exits(ExitCode.verification));
    });
  });

  group('requests', () {
    test('signed requests verify against the exact path and body sent',
        () async {
      late http.Request seen;
      final c = client((req) async {
        seen = req;
        return http.Response('', 204);
      }, base: 'https://relay.example.com/prefix/');
      await c.ack('01abcdefghjkmnpqrstvwxyz00');

      expect(seen.method, 'POST');
      expect(
          seen.url.path, '/prefix/v1/messages/01ABCDEFGHJKMNPQRSTVWXYZ00/ack');
      final auth = RequestAuth.parseHeader(seen.headers['authorization']!);
      await auth.verify(keys.publicKeys,
          method: 'POST', path: seen.url.path, body: seen.bodyBytes);
      expect(auth.deviceId, (await keys.fingerprint()).id);
    });

    test('public lookups are not signed', () async {
      late http.Request seen;
      final c = client((req) async {
        seen = req;
        return http.Response('{"devices":[],"revocations":[]}', 200);
      });
      final r = await c.userDevices('Kofi');
      expect(seen.url.path, '/v1/users/kofi/devices');
      expect(seen.headers.containsKey('authorization'), isFalse);
      expect(r.devices, isEmpty);
    });

    test('malformed device rows are set aside, not used', () async {
      final c = client((_) async => http.Response(
          jsonEncode({
            'devices': [
              {'id': 'X', 'statement': 'nonsense', 'ssh_sig': 'x'},
            ],
            'revocations': [
              {'statement': 'nonsense', 'signature': 'x'},
            ],
          }),
          200));
      final r = await c.userDevices('kofi');
      expect(r.devices, isEmpty);
      expect(r.revocations, isEmpty);
      expect(r.malformed, hasLength(2));
    });

    test('message ids are validated before any request', () async {
      var calls = 0;
      final c = client((_) async {
        calls++;
        return http.Response('', 204);
      });
      expect(() => c.ack('../../v1/devices'), exits(ExitCode.usage));
      expect(() => c.download(''), exits(ExitCode.usage));
      expect(calls, 0);
    });

    test('inbox entries are parsed', () async {
      final c = client((_) async => http.Response(
          jsonEncode({
            'messages': [
              {
                'id': '01JF3K8Q00000000000000000A',
                'from': {'github': 'qharny', 'device': '4F2A91C37B0ED21588AF'},
                'label': '.env',
                'size': 1311,
                'created': '2026-12-02T07:10:00Z',
                'expires': '2026-12-02T11:10:00Z',
              },
            ],
          }),
          200));
      final item = (await c.inbox()).single;
      expect(item.fromGithub, 'qharny');
      expect(item.size, 1311);
      expect(item.expires, DateTime.utc(2026, 12, 2, 11, 10));
      expect(item.toJson()['label'], '.env');
    });
  });
}
