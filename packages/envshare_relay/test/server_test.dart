// The relay API, called in-process with real request signatures, real
// envelopes and real ssh-keygen attestations.
import 'dart:convert';

import 'package:envshare_core/envshare_core.dart';
import 'package:envshare_relay/envshare_relay.dart';
import 'package:test/test.dart';

import 'support.dart';

void main() {
  late TestEnv env;
  late MemoryStore store;
  late Api api;
  late TestDevice qharny, kofi, kofi2;
  late String qharnyKey, kofiKey;

  setUp(() async {
    env = await TestEnv.create();
    store = MemoryStore();
    api = Api(env.relay(store), env);
    qharnyKey = await env.sshKey('qharny');
    kofiKey = await env.sshKey('kofi');
    qharny = await env.device('qharny', 'laptop', qharnyKey);
    kofi = await env.device('kofi', 'laptop', kofiKey);
    kofi2 = await env.device('kofi', 'desktop', kofiKey);
  });
  tearDown(() async => env.dispose());

  Future<void> registerAll() async {
    for (final d in [qharny, kofi, kofi2]) {
      expect((await api.register(d)).status, 201);
    }
  }

  test('healthz', () async {
    final r = await api.call('GET', '/healthz');
    expect(r.status, 200);
    expect(r.json, {'ok': true});
  });

  test('unknown endpoints return a JSON 404', () async {
    final r = await api.call('GET', '/v2/nothing');
    expect(r.status, 404);
    expect(r.errorCode, 'not_found');
  });

  group('registration', () {
    test('accepts a GitHub-signed device and lists it', () async {
      final r = await api.register(kofi);
      expect(r.status, 201, reason: '$r');
      expect(r.json['id'], kofi.id);
      expect((await api.register(kofi)).status, 200, reason: 'idempotent');

      final list = (await api.call('GET', '/v1/users/KOFI/devices')).json;
      final row = (list['devices'] as List).single as Map;
      expect(row['id'], kofi.id);
      expect(row['statement'], kofi.attestation.statementText);
      expect(row['ssh_sig'], kofi.attestation.sshSignature);
    });

    test('rejects an attestation not signed by a key on GitHub', () async {
      final evilKey = await env.sshKey('evil');
      final forged = await env.device('kofi', 'evil', evilKey);
      final r = await api.register(forged);
      expect(r.status, 403, reason: '$r');
      expect(r.errorCode, 'bad_signature');
    });

    test('rejects unknown GitHub users', () async {
      final key = await env.sshKey('ghost');
      env.github.keys.remove('ghost');
      final r = await api.register(await env.device('ghost', 'x', key));
      expect(r.status, 422);
    });

    test(
        'accepts users with no SSH keys on GitHub (clients mark them unverified)',
        () async {
      final key = await env.sshKey('ama', publish: false);
      final r = await api.register(await env.device('ama', 'laptop', key));
      expect(r.status, 201, reason: '$r');
    });

    test('must be signed by the device being registered', () async {
      final r = await api.call('POST', '/v1/devices',
          json: kofi.attestation.toJson(), as: kofi2);
      expect(r.status, 401, reason: '$r');
    });

    test('GitHub down is a 503, not a silent accept', () async {
      env.github.down = true;
      final r = await api.register(kofi);
      expect(r.status, 503);
    });
  });

  group('authentication', () {
    test('missing, unknown, stale and replayed signatures are refused',
        () async {
      await registerAll();
      expect((await api.call('GET', '/v1/inbox')).status, 401);

      final stranger = await env.device('kofi', 'x', kofiKey);
      expect((await api.call('GET', '/v1/inbox', as: stranger)).status, 401);

      final ok = await api.call('GET', '/v1/inbox', as: kofi);
      expect(ok.status, 200);
      final replay = await api.call('GET', '/v1/inbox',
          replayAuthorization: api.lastAuthorization);
      expect(replay.status, 401);
      expect(replay.errorCode, 'replayed');

      final auth = await RequestAuth.sign(kofi.keys,
          method: 'GET', path: '/v1/inbox', now: env.now);
      env.now = env.now.add(const Duration(minutes: 6));
      final stale = await api.call('GET', '/v1/inbox',
          replayAuthorization: auth.toHeader());
      expect(stale.status, 401);
    });

    test('a signature for one path is useless on another', () async {
      await registerAll();
      final auth = await RequestAuth.sign(kofi.keys,
          method: 'GET', path: '/v1/inbox', now: env.now);
      final r = await api.call('DELETE', '/v1/messages/01ABC',
          replayAuthorization: auth.toHeader());
      expect(r.status, 401);
    });
  });

  group('messages', () {
    setUp(registerAll);

    test('upload, inbox, download, ack: burns after every device read it',
        () async {
      final e = await api.seal(qharny, [kofi, kofi2]);
      final up = await api.upload(qharny, e);
      expect(up.status, 201, reason: '$up');
      expect(up.json['expires'], formatTimestamp(e.expires));

      final inbox = (await api.call('GET', '/v1/inbox', as: kofi)).json;
      final item = (inbox['messages'] as List).single as Map;
      expect(item['id'], e.id);
      expect(item['from'], {'github': 'qharny', 'device': qharny.id});
      expect(item['label'], '.env');
      expect(item['size'], utf8.encode(e.encode()).length);
      expect((await api.call('GET', '/v1/inbox', as: qharny)).json['messages'],
          isEmpty);

      final dl = await api.call('GET', '/v1/messages/${e.id}', as: kofi);
      expect(dl.status, 200);
      expect(dl.body, e.encode(), reason: 'byte for byte');
      expect((await api.call('GET', '/v1/messages/${e.id}', as: qharny)).status,
          404);

      expect(
          (await api.call('POST', '/v1/messages/${e.id}/ack', as: kofi)).status,
          204);
      expect((await api.call('GET', '/v1/messages/${e.id}', as: kofi)).status,
          404);
      expect(
          (await api.call('POST', '/v1/messages/${e.id}/ack', as: kofi)).status,
          404);
      expect((await api.call('GET', '/v1/messages/${e.id}', as: kofi2)).status,
          200);
      expect(
          (await api.call('POST', '/v1/messages/${e.id}/ack', as: kofi2))
              .status,
          204);
      expect(await store.purgeExpired(env.now.add(const Duration(days: 30))), 0,
          reason: 'already deleted');
    });

    test('the sender must be the signing device', () async {
      final e = await api.seal(qharny, [kofi]);
      final r = await api.upload(kofi, e);
      expect(r.status, 403);
    });

    test('envelopes with a bad signature are refused', () async {
      final e = await api.seal(qharny, [kofi]);
      final j = jsonDecode(e.encode()) as Map<String, Object?>;
      j['label'] = 'changed';
      final r = await api.call('POST', '/v1/messages', json: j, as: qharny);
      expect(r.status, 400, reason: '$r');
      expect(r.errorCode, 'bad_envelope');
    });

    test('unknown recipient devices are refused', () async {
      final ghost = await env.device('kofi', 'ghost', kofiKey);
      final r = await api.upload(qharny, await api.seal(qharny, [kofi, ghost]));
      expect(r.status, 422);
      expect(r.errorCode, 'unknown_recipient');
    });

    test('bodies over 64 KB are refused', () async {
      final r = await api.call('POST', '/v1/messages',
          raw: 'x' * (EnvelopeLimits.maxBytes + 1), as: qharny);
      expect(r.status, 413);
    });

    test('duplicate ids are refused', () async {
      final e = await api.seal(qharny, [kofi]);
      expect((await api.upload(qharny, e)).status, 201);
      expect((await api.upload(qharny, e)).status, 409);
    });

    test('expiry: hidden when expired, purged by the job', () async {
      final e =
          await api.seal(qharny, [kofi], ttl: const Duration(minutes: 10));
      await api.upload(qharny, e);
      env.now = env.now.add(const Duration(minutes: 11));
      expect((await api.call('GET', '/v1/inbox', as: kofi)).json['messages'],
          isEmpty);
      expect((await api.call('GET', '/v1/messages/${e.id}', as: kofi)).status,
          404);
      expect(await api.relay.purge(), 1);
    });

    test('cancel: sender only', () async {
      final e = await api.seal(qharny, [kofi]);
      await api.upload(qharny, e);
      expect(
          (await api.call('DELETE', '/v1/messages/${e.id}', as: kofi)).status,
          403);
      expect(
          (await api.call('DELETE', '/v1/messages/${e.id}', as: qharny)).status,
          204);
      expect((await api.call('GET', '/v1/messages/${e.id}', as: kofi)).status,
          404);
    });

    test('sends are rate limited per device', () async {
      final limited = Api(
        env.relay(store,
            limits:
                const RateLimits(sendsPerDevice: Limit(2, Duration(hours: 1)))),
        env,
      );
      for (var i = 0; i < 2; i++) {
        expect(
            (await limited.upload(qharny, await api.seal(qharny, [kofi])))
                .status,
            201);
      }
      final r = await limited.upload(qharny, await api.seal(qharny, [kofi]));
      expect(r.status, 429);
    });
  });

  group('revocation', () {
    setUp(registerAll);

    Future<ApiResponse> revoke(RevocationStatement s, String sig) =>
        api.call('POST', '/v1/devices/${s.deviceId}/revoke',
            json: {'statement': s.toText(), 'signature': sig});

    test('by another of the user\'s devices', () async {
      final s = RevocationStatement(
          github: 'kofi',
          deviceId: kofi2.id,
          revokedBy: DeviceRevocationSigner(kofi.id),
          created: env.now);
      final r = await revoke(s, await s.signWithDevice(kofi.keys));
      expect(r.status, 200, reason: '$r');

      final list = (await api.call('GET', '/v1/users/kofi/devices')).json;
      expect((list['devices'] as List).map((d) => (d as Map)['id']), [kofi.id]);
      expect((list['revocations'] as List).single, {
        'statement': s.toText(),
        'signature': await s.signWithDevice(kofi.keys),
      });
      // The revoked device can no longer use the API, nor be sent to.
      expect((await api.call('GET', '/v1/inbox', as: kofi2)).status, 403);
      expect((await api.upload(qharny, await api.seal(qharny, [kofi2]))).status,
          422);
      expect((await api.register(kofi2)).status, 409);
    });

    test('with the GitHub SSH key', () async {
      final s = RevocationStatement(
          github: 'kofi',
          deviceId: kofi.id,
          revokedBy: const SshRevocationSigner(),
          created: env.now);
      final sig =
          await env.sshSign(kofiKey, RevocationStatement.namespace, s.toText());
      expect((await revoke(s, sig)).status, 200);
    });

    test('by someone else\'s device or SSH key: refused', () async {
      final byOther = RevocationStatement(
          github: 'kofi',
          deviceId: kofi.id,
          revokedBy: DeviceRevocationSigner(qharny.id),
          created: env.now);
      expect(
          (await revoke(byOther, await byOther.signWithDevice(qharny.keys)))
              .status,
          403);

      final ssh = RevocationStatement(
          github: 'kofi',
          deviceId: kofi.id,
          revokedBy: const SshRevocationSigner(),
          created: env.now);
      final wrongKey = await env.sshSign(
          qharnyKey, RevocationStatement.namespace, ssh.toText());
      expect((await revoke(ssh, wrongKey)).status, 403);

      final list = (await api.call('GET', '/v1/users/kofi/devices')).json;
      expect(list['devices'] as List, hasLength(2));
    });
  });
}
