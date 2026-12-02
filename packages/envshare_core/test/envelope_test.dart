import 'dart:convert';

import 'package:envshare_core/envshare_core.dart';
import 'package:envshare_core/src/crypto/keys.dart' show signWithContext;
import 'package:test/test.dart';

import 'helpers.dart';

void main() {
  late DeviceKeyPair qharny, kofiLaptop, kofiDesktop, ama, mallory;

  setUpAll(() async {
    qharny = await testDevice(0x10);
    kofiLaptop = await testDevice(0x20);
    kofiDesktop = await testDevice(0x30);
    ama = await testDevice(0x40);
    mallory = await testDevice(0x50);
  });

  Future<Envelope> seal({
    List<RecipientDevice>? to,
    Payload? payload,
    String? label = '.env.staging',
    Duration ttl = const Duration(hours: 4),
  }) =>
      sealEnvelope(
        sender: qharny,
        senderGithub: 'qharny',
        recipients: to ??
            [
              RecipientDevice(github: 'kofi', keys: kofiLaptop.publicKeys),
              RecipientDevice(github: 'kofi', keys: kofiDesktop.publicKeys),
              RecipientDevice(github: 'ama', keys: ama.publicKeys),
            ],
        payload: payload ?? samplePayload(),
        label: label,
        ttl: ttl,
        now: testNow,
      );

  Future<OpenedEnvelope> open(
    Envelope env,
    DeviceKeyPair me,
    String github, {
    DeviceKeyPair? sender,
    DateTime? now,
  }) =>
      openEnvelope(
        env,
        recipient: me,
        recipientGithub: github,
        senderKeys: (sender ?? qharny).publicKeys,
        now: now ?? testNow.add(const Duration(minutes: 1)),
      );

  group('round trip', () {
    test('every recipient device decrypts the same payload', () async {
      final env = Envelope.decode((await seal()).encode());
      for (final (dev, gh) in [
        (kofiLaptop, 'kofi'),
        (kofiDesktop, 'kofi'),
        (ama, 'ama'),
      ]) {
        final opened = await open(env, dev, gh);
        expect(opened.payload.entries, samplePayload().entries);
      }
    });

    test('single recipient, no label, empty payload', () async {
      final env = await seal(
        to: [RecipientDevice(github: 'ama', keys: ama.publicKeys)],
        payload: Payload.dotenv(const []),
        label: null,
      );
      expect(env.toJson().containsKey('label'), isFalse);
      expect((await open(env, ama, 'ama')).payload.entries, isEmpty);
    });

    test('multi-line and unicode values survive', () async {
      final p = Payload.dotenv([
        ('PEM', '-----BEGIN KEY-----\nabc\n-----END KEY-----\n'),
        ('GREETING', 'akwaaba \u{1F44B} "quoted" \\ back\tslash'),
      ]);
      final env = await seal(
        to: [RecipientDevice(github: 'ama', keys: ama.publicKeys)],
        payload: p,
      );
      expect((await open(env, ama, 'ama')).payload.entries, p.entries);
    });

    test('ciphertext length hides the payload size within 256 bytes', () async {
      final a = await seal(payload: Payload.dotenv([('A', 'x')]));
      final b = await seal(payload: Payload.dotenv([('A', 'x' * 150)]));
      expect(a.ciphertext.length, b.ciphertext.length);
      expect(a.ciphertext.length, 256 + 16);
    });

    test('two seals of the same input differ (fresh randomness)', () async {
      final a = await seal();
      final b = await seal();
      expect(a.id, isNot(b.id));
      expect(a.epk, isNot(b.epk));
      expect(a.ciphertext, isNot(b.ciphertext));
    });
  });

  group('rejections', () {
    test('a device that is not a recipient', () async {
      final env = await seal();
      expect(() => open(env, mallory, 'mallory'),
          throwsA(isA<NotARecipientException>()));
    });

    test('recipient listed under another GitHub user', () async {
      final env = await seal();
      expect(
          () => open(env, ama, 'kofi'), throwsA(isA<VerificationException>()));
    });

    test('wrong sender keys (relay swapped the sender)', () async {
      final env = await seal();
      expect(() => open(env, ama, 'ama', sender: mallory),
          throwsA(isA<VerificationException>()));
    });

    test('expired', () async {
      final env = await seal(ttl: const Duration(hours: 1));
      expect(
        () => open(env, ama, 'ama',
            now: testNow.add(const Duration(hours: 1, seconds: 1))),
        throwsA(isA<ExpiredException>()),
      );
      // Exactly at expiry is still allowed.
      await open(env, ama, 'ama', now: testNow.add(const Duration(hours: 1)));
    });

    test('created too far in the future', () async {
      final env = await seal();
      expect(
        () => open(env, ama, 'ama',
            now: testNow.subtract(const Duration(minutes: 6))),
        throwsA(isA<VerificationException>()),
      );
    });

    test('expiry outside 1 minute to 7 days', () async {
      expect(() => seal(ttl: const Duration(days: 7, seconds: 1)),
          throwsA(isA<LimitException>()));
      expect(() => seal(ttl: const Duration(seconds: 59)),
          throwsA(isA<LimitException>()));
    });

    test('envelope over 64 KB is refused at seal time', () async {
      final big = Payload.dotenv([('BIG', 'x' * 60000)]);
      expect(() => seal(payload: big), throwsA(isA<LimitException>()));
    });

    test('duplicate recipient device', () async {
      expect(
        () => seal(to: [
          RecipientDevice(github: 'ama', keys: ama.publicKeys),
          RecipientDevice(github: 'ama', keys: ama.publicKeys),
        ]),
        throwsA(isA<EnvshareFormatException>()),
      );
    });

    test('low-order recipient key', () async {
      final evil = PublicDeviceKeys(
        ed25519: ama.publicKeys.ed25519,
        x25519: List.filled(32, 0),
      );
      expect(
        () => seal(to: [RecipientDevice(github: 'ama', keys: evil)]),
        throwsA(isA<VerificationException>()),
      );
    });
  });

  group('decode is strict', () {
    late Map<String, dynamic> json;
    setUp(() async {
      json = jsonDecode((await seal()).encode()) as Map<String, dynamic>;
    });

    void rejects(void Function(Map<String, dynamic>) change) {
      change(json);
      expect(() => Envelope.decode(jsonEncode(json)),
          throwsA(isA<EnvshareException>()));
    }

    test('unknown top-level field', () => rejects((j) => j['extra'] = 1));
    test('unknown recipient field',
        () => rejects((j) => (j['recipients'] as List)[0]['x'] = 1));
    test('wrong version', () => rejects((j) => j['v'] = 2));
    test('null label', () => rejects((j) => j['label'] = null));
    test('uppercase username',
        () => rejects((j) => (j['from'] as Map)['github'] = 'QHARNY'));
    test(
        'url-safe base64',
        () =>
            rejects((j) => j['epk'] = base64Url.encode(List.filled(32, 0xfb))));
    test(
        'base64 without padding',
        () => rejects(
            (j) => j['epk'] = (j['epk'] as String).replaceAll('=', '')));
    test('bad timestamp', () => rejects((j) => j['created'] = '2026-12-02'));
    test('not JSON', () {
      expect(() => Envelope.decode('{'), throwsA(isA<EnvshareException>()));
      expect(() => Envelope.decode('[]'), throwsA(isA<EnvshareException>()));
    });

    test('non-canonical key order is accepted and re-encoded canonically', () {
      final reordered = jsonEncode(Map.fromEntries(
          json.entries.toList()..sort((a, b) => b.key.compareTo(a.key))));
      final env = Envelope.decode(reordered);
      expect(env.encode(), isNot(reordered));
      expect(jsonDecode(env.encode()), json);
    });
  });

  group('tampering', () {
    test('flipping any single byte of the envelope breaks it', () async {
      final env = await seal(
        to: [RecipientDevice(github: 'ama', keys: ama.publicKeys)],
      );
      final bytes = utf8.encode(env.encode());
      var formatFailures = 0, cryptoFailures = 0;
      for (var i = 0; i < bytes.length; i++) {
        final t = List<int>.from(bytes)..[i] ^= 0x01;
        try {
          final decoded = Envelope.decode(utf8.decode(t));
          await open(decoded, ama, 'ama');
          fail('byte $i flipped and the envelope still opened');
        } on EnvshareException catch (e) {
          e is EnvshareFormatException ? formatFailures++ : cryptoFailures++;
        } on FormatException {
          formatFailures++; // invalid UTF-8
        }
      }
      expect(formatFailures + cryptoFailures, bytes.length);
      expect(cryptoFailures, greaterThan(0));
    }, timeout: const Timeout(Duration(minutes: 2)));

    test('payload is bound to the header even without the signature', () async {
      // Simulates a verifier bug that skips signature checks: the sender's
      // own key re-signs a header with a changed label, and decryption must
      // still fail because the header hash is the payload's associated data.
      final env = await seal(
        to: [RecipientDevice(github: 'ama', keys: ama.publicKeys)],
      );
      final changedHeader = {...env.header, 'label': 'something-else'};
      final forged = Envelope(
        id: env.id,
        from: env.from,
        created: env.created,
        expires: env.expires,
        label: 'something-else',
        epk: env.epk,
        recipients: env.recipients,
        nonce: env.nonce,
        ciphertext: env.ciphertext,
        sig: await signWithContext(
          qharny,
          SigningContext.envelope,
          Envelope.signedBytes(changedHeader, env.ciphertext),
        ),
      );
      expect(
          () => open(forged, ama, 'ama'), throwsA(isA<DecryptionException>()));
    });

    test('a wrapped key moved to another entry does not unwrap', () async {
      final env = await seal();
      final entries = env.recipients;
      // Give ama's entry kofi's wrapped key, re-signed by the sender.
      final swapped = [
        entries[0],
        entries[1],
        RecipientEntry(
          github: 'ama',
          device: entries[2].device,
          nonce: entries[0].nonce,
          wrappedKey: entries[0].wrappedKey,
        ),
      ];
      final header = Envelope.headerJson(
        id: env.id,
        from: env.from,
        created: env.created,
        expires: env.expires,
        label: env.label,
        epk: env.epk,
        recipients: swapped,
        nonce: env.nonce,
      );
      final forged = Envelope(
        id: env.id,
        from: env.from,
        created: env.created,
        expires: env.expires,
        label: env.label,
        epk: env.epk,
        recipients: swapped,
        nonce: env.nonce,
        ciphertext: env.ciphertext,
        sig: await signWithContext(qharny, SigningContext.envelope,
            Envelope.signedBytes(header, env.ciphertext)),
      );
      expect(
          () => open(forged, ama, 'ama'), throwsA(isA<DecryptionException>()));
    });
  });
}
