// Input validation paths: every way a caller or a hostile peer can hand
// envshare_core something wrong must end in a clear error.
import 'dart:convert';

import 'package:envshare_core/envshare_core.dart';
import 'package:test/test.dart';

import 'helpers.dart';

void main() {
  group('request signing', () {
    test('method must be uppercase and path a single absolute line', () async {
      final keys = await testDevice(0x10);
      for (final (method, path) in [
        ('get', '/v1/inbox'),
        ('', '/v1/inbox'),
        ('GET', 'v1/inbox'),
        ('GET', '/v1/inbox\nX-Evil: 1'),
      ]) {
        expect(() => RequestAuth.sign(keys, method: method, path: path),
            throwsArgumentError,
            reason: '$method $path');
      }
    });

    test('verification fails for keys of another device id', () async {
      final a = await testDevice(0x10);
      final b = await testDevice(0x20);
      final auth = await RequestAuth.sign(a, method: 'GET', path: '/v1/inbox');
      expect(() => auth.verify(b.publicKeys, method: 'GET', path: '/v1/inbox'),
          throwsA(isA<VerificationException>()));
    });
  });

  group('revocation statements', () {
    test('unknown revoked-by values and misplaced lines are refused', () async {
      final id = (await (await testDevice(0x10)).fingerprint()).id;
      final good = RevocationStatement(
        github: 'qharny',
        deviceId: id,
        revokedBy: const SshRevocationSigner(),
        created: testNow,
      ).toText();
      for (final bad in [
        good.replaceFirst('revoked-by: ssh', 'revoked-by: everyone'),
        good.replaceFirst('revoked-by: ssh', 'revoked-by: device:nothex'),
        good.replaceFirst('github: qharny', 'user: qharny'),
      ]) {
        expect(() => RevocationStatement.parse(bad),
            throwsA(isA<EnvshareFormatException>()),
            reason: bad);
      }
      expect(
        () => RevocationStatement(
          github: 'qharny',
          deviceId: 'not-an-id',
          revokedBy: const SshRevocationSigner(),
          created: testNow,
        ),
        throwsA(isA<EnvshareFormatException>()),
      );
    });

    test('an SSH-signed revocation cannot be checked as a device one',
        () async {
      final keys = await testDevice(0x10);
      final s = RevocationStatement(
        github: 'qharny',
        deviceId: (await keys.fingerprint()).id,
        revokedBy: const SshRevocationSigner(),
        created: testNow,
      );
      expect(
          () => s.verifyDeviceSignature(
              keys.publicKeys, base64.encode(List.filled(64, 0))),
          throwsA(isA<VerificationException>()));
    });
  });

  group('identity file', () {
    test('an empty passphrase is a programming error, not "no passphrase"', () {
      expect(
          () => KeyFile.seal(const [1], passphrase: ''), throwsArgumentError);
    });

    test('unknown KDFs and versions are refused', () {
      expect(
        () => KeyFile.open(
            '{"v":1,"kdf":{"alg":"scrypt"},"nonce":"","ciphertext":""}',
            passphrase: 'x'),
        throwsA(isA<EnvshareFormatException>()),
      );
      expect(() => KeyFile.open('{"v":2,"kdf":{"alg":"none"},"plaintext":""}'),
          throwsA(isA<EnvshareFormatException>()));
      expect(() => KeyFile.open('[]'), throwsA(isA<EnvshareFormatException>()));
    });
  });

  group('sealing', () {
    test('needs at least one recipient', () async {
      expect(
        () async => sealEnvelope(
          sender: await testDevice(0x10),
          senderGithub: 'qharny',
          recipients: const [],
          payload: samplePayload(),
        ),
        throwsArgumentError,
      );
    });

    test('payloads must be UTF-8 JSON', () {
      expect(() => Payload.decode([0xff, 0xfe, 0xfd]),
          throwsA(isA<EnvshareFormatException>()));
      expect(() => Payload.decode(utf8.encode('[]')),
          throwsA(isA<EnvshareFormatException>()));
    });

    test('asMap keeps the last value per name and the order of entries', () {
      final p = Payload.dotenv([('B', '2'), ('A', '1')]);
      expect(p.asMap.keys, ['B', 'A']);
      expect(p.asMap['A'], '1');
    });
  });

  group('identities', () {
    test('fingerprints compare by value and work as set and map keys',
        () async {
      final keys = await testDevice(0x10);
      final a = await keys.fingerprint();
      final b = Fingerprint.parse(a.display.toLowerCase());
      expect(a, b);
      expect({a, b}, hasLength(1));
      expect('$a', a.display);
    });

    test('generated device keys are random', () async {
      final a = await DeviceKeyPair.generate();
      final b = await DeviceKeyPair.generate();
      expect(a.publicKeys.sameAs(b.publicKeys), isFalse);
    });

    test('isNormalizedGithubUsername only accepts the stored form', () {
      expect(isNormalizedGithubUsername('kofi'), isTrue);
      expect(isNormalizedGithubUsername('Kofi'), isFalse);
      expect(isNormalizedGithubUsername('-kofi'), isFalse);
    });

    test('errors describe themselves', () {
      expect('${const VerificationException('bad sig')}',
          'VerificationException: bad sig');
    });
  });
}
