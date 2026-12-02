// Cross-implementation check: test/vectors/envelope_v1.json was produced by
// tool/reference_envelope.py, an independent implementation of
// docs/PROTOCOL.md on libsodium. The Dart code must reproduce it byte for
// byte and be able to open it.
import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:envshare_core/src/encoding.dart';
import 'package:envshare_core/src/envelope/seal.dart' show SealRandomness;
import 'package:test/test.dart';

void main() {
  final vector = jsonDecode(
    File('test/vectors/envelope_v1.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final inputs = vector['inputs'] as Map<String, dynamic>;
  final expected = vector['envelope'] as String;

  Future<(DeviceKeyPair, String)> device(Map<String, dynamic> d) async {
    final keys = await DeviceKeyPair.fromSecrets(
      ed25519Seed: hexDecode(d['ed25519_seed'] as String),
      x25519Private: hexDecode(d['x25519_private'] as String),
    );
    expect(hex(keys.publicKeys.ed25519), d['ed25519_public']);
    expect(hex(keys.publicKeys.x25519), d['x25519_public']);
    expect((await keys.fingerprint()).id, d['device_id']);
    return (keys, d['github'] as String);
  }

  test('Dart seal reproduces the libsodium reference envelope', () async {
    final (sender, senderGithub) =
        await device(inputs['sender'] as Map<String, dynamic>);
    final recipients = [
      for (final r in inputs['recipients'] as List<dynamic>)
        await device(r as Map<String, dynamic>),
    ];
    final env = await sealEnvelope(
      sender: sender,
      senderGithub: senderGithub,
      recipients: [
        for (final (k, g) in recipients)
          RecipientDevice(github: g, keys: k.publicKeys),
      ],
      payload: Payload.dotenv([
        for (final e in inputs['entries'] as List<dynamic>)
          ((e as List<dynamic>)[0] as String, e[1] as String),
      ]),
      label: inputs['label'] as String,
      ttl: Duration(seconds: inputs['ttl_seconds'] as int),
      now: parseTimestamp(inputs['created'] as String, field: 'created'),
      randomness: SealRandomness(
        ulid: hexDecode(inputs['ulid_randomness'] as String),
        ephemeralPrivate: hexDecode(inputs['ephemeral_private'] as String),
        contentKey: hexDecode(inputs['content_key'] as String),
        payloadNonce: hexDecode(inputs['payload_nonce'] as String),
        wrapNonces: [
          for (final n in inputs['wrap_nonces'] as List<dynamic>)
            hexDecode(n as String),
        ],
      ),
    );
    expect(env.encode(), expected);
  });

  test('every recipient device opens the reference envelope', () async {
    final (sender, _) = await device(inputs['sender'] as Map<String, dynamic>);
    final env = Envelope.decode(expected);
    expect(env.encode(), expected);
    for (final r in inputs['recipients'] as List<dynamic>) {
      final (keys, github) = await device(r as Map<String, dynamic>);
      final opened = await openEnvelope(
        env,
        recipient: keys,
        recipientGithub: github,
        senderKeys: sender.publicKeys,
        now: parseTimestamp(inputs['created'] as String, field: 'created'),
      );
      expect(opened.payload.entries.map((e) => [e.$1, e.$2]).toList(),
          inputs['entries']);
    }
  });
}
