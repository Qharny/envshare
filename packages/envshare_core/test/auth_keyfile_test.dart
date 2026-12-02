import 'dart:convert';

import 'package:envshare_core/envshare_core.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const fastParams = Argon2Params(memoryKiB: 64, iterations: 1, parallelism: 1);

void main() {
  late DeviceKeyPair device, other;
  setUpAll(() async {
    device = await testDevice(0x10);
    other = await testDevice(0x20);
  });

  group('request auth', () {
    final body = utf8.encode('{"hello":"relay"}');

    Future<RequestAuth> sign() => RequestAuth.sign(device,
        method: 'POST', path: '/v1/messages', body: body, now: testNow);

    Future<void> verify(RequestAuth a,
            {String method = 'POST',
            String path = '/v1/messages',
            List<int>? b,
            DateTime? now,
            DeviceKeyPair? keys}) =>
        a.verify((keys ?? device).publicKeys,
            method: method, path: path, body: b ?? body, now: now ?? testNow);

    test('header round trip and verification', () async {
      final auth = await sign();
      final header = auth.toHeader();
      expect(header, startsWith('envshare device=${auth.deviceId}, ts='));
      final parsed = RequestAuth.parseHeader(header);
      await verify(parsed);
      await verify(parsed, now: testNow.add(const Duration(minutes: 5)));
    });

    test('identical requests in the same second still differ (nonce)',
        () async {
      final a = await sign();
      final b = await sign();
      expect(a.signature, isNot(b.signature));
      await verify(a);
      await verify(b);
      final swapped = RequestAuth(
          deviceId: a.deviceId,
          timestamp: a.timestamp,
          nonce: b.nonce,
          signature: a.signature);
      expect(() => verify(swapped), throwsA(isA<VerificationException>()));
    });

    test('rejects any change to method, path, body, time or key', () async {
      final a = await sign();
      final v = throwsA(isA<VerificationException>());
      expect(() => verify(a, method: 'DELETE'), v);
      expect(() => verify(a, path: '/v1/messages?x=1'), v);
      expect(() => verify(a, b: utf8.encode('{}')), v);
      expect(() => verify(a, now: testNow.add(const Duration(minutes: 6))), v);
      expect(() => verify(a, keys: other), v);
    });

    test('malformed headers', () {
      for (final bad in [
        '',
        'Bearer abc',
        'envshare device=abc, ts=1, sig=x',
        'envshare device=4F2A91C37B0ED21588AF, ts=01, sig=${'A' * 86}==',
        'envshare device=4F2A91C37B0ED21588AF, ts=1, sig=${'A' * 86}==',
        'envshare device=4F2A91C37B0ED21588AF, ts=1, nonce=AA==, sig=${'A' * 86}==',
      ]) {
        expect(() => RequestAuth.parseHeader(bad),
            throwsA(isA<EnvshareFormatException>()));
      }
    });
  });

  group('identity key file', () {
    final secret = utf8.encode('{"ed25519_seed":"..."}');

    test('round trip with passphrase', () async {
      final text = await KeyFile.seal(secret,
          passphrase: 'correct horse', params: fastParams);
      expect(KeyFile.needsPassphrase(text), isTrue);
      expect(text, isNot(contains('ed25519_seed')));
      expect(await KeyFile.open(text, passphrase: 'correct horse'), secret);
    });

    test('wrong or missing passphrase', () async {
      final text = await KeyFile.seal(secret,
          passphrase: 'correct horse', params: fastParams);
      expect(() => KeyFile.open(text, passphrase: 'wrong'),
          throwsA(isA<DecryptionException>()));
      expect(() => KeyFile.open(text), throwsA(isA<DecryptionException>()));
    });

    test('lowering the stored cost parameters is detected', () async {
      final text =
          await KeyFile.seal(secret, passphrase: 'pw', params: fastParams);
      final j = jsonDecode(text) as Map<String, dynamic>;
      (j['kdf'] as Map<String, dynamic>)['m'] = 32;
      expect(() => KeyFile.open(jsonEncode(j), passphrase: 'pw'),
          throwsA(isA<DecryptionException>()));
    });

    test('refuses absurd cost parameters before running Argon2id', () async {
      final text =
          await KeyFile.seal(secret, passphrase: 'pw', params: fastParams);
      final j = jsonDecode(text) as Map<String, dynamic>;
      (j['kdf'] as Map<String, dynamic>)['m'] = 1 << 30;
      expect(() => KeyFile.open(jsonEncode(j), passphrase: 'pw'),
          throwsA(isA<EnvshareFormatException>()));
    });

    test('no-passphrase mode for CI', () async {
      final text = await KeyFile.seal(secret, passphrase: null);
      expect(KeyFile.needsPassphrase(text), isFalse);
      expect(await KeyFile.open(text), secret);
    });
  });
}
