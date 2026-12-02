import 'dart:typed_data';

import '../crypto/keys.dart';
import '../crypto/padding.dart';
import '../crypto/primitives.dart';
import '../encoding.dart';
import '../errors.dart';
import '../identity/github.dart';
import 'envelope.dart';
import 'payload.dart';

/// HKDF `info` for deriving a per-device wrap key.
const wrapInfo = 'envshare-v1-wrap';

/// A recipient device whose keys the caller has already verified against
/// GitHub (or pinned after a fingerprint check).
final class RecipientDevice {
  RecipientDevice({required String github, required this.keys})
      : github = normalizeGithubUsername(github);

  final String github;
  final PublicDeviceKeys keys;
}

/// Fixed randomness, for reproducing test vectors only. Production code must
/// leave `randomness` null in [sealEnvelope].
final class SealRandomness {
  const SealRandomness({
    required this.ulid,
    required this.ephemeralPrivate,
    required this.contentKey,
    required this.payloadNonce,
    required this.wrapNonces,
  });

  final List<int> ulid;
  final List<int> ephemeralPrivate;
  final List<int> contentKey;
  final List<int> payloadNonce;
  final List<List<int>> wrapNonces;
}

/// Associated data for sealing the content key to one device. Binds the
/// wrapped key to this message and this recipient entry.
Uint8List wrapAad(String id, String github, String device) =>
    utf8Bytes('$wrapInfo\n$id\n$github\n$device');

Future<Uint8List> _wrapKey(
  List<int> sharedSecret,
  List<int> epk,
  List<int> devicePublic,
) =>
    hkdfSha256(
      ikm: sharedSecret,
      salt: concatBytes([epk, devicePublic]),
      info: utf8Bytes(wrapInfo),
    );

/// Encrypts [payload] to every device in [recipients] and signs the result.
///
/// Steps (docs/PROTOCOL.md): fresh content key K and ephemeral X25519 key;
/// K sealed per device under HKDF(X25519(eph, device), epk ‖ device, info);
/// padded payload sealed under K with SHA-256(header) as associated data;
/// Ed25519 signature over everything.
Future<Envelope> sealEnvelope({
  required DeviceKeyPair sender,
  required String senderGithub,
  required List<RecipientDevice> recipients,
  required Payload payload,
  String? label,
  Duration ttl = EnvelopeLimits.defaultTtl,
  DateTime? now,
  SealRandomness? randomness,
}) async {
  if (recipients.isEmpty) {
    throw ArgumentError('at least one recipient device is required');
  }
  if (ttl < EnvelopeLimits.minTtl || ttl > EnvelopeLimits.maxTtl) {
    throw const LimitException('expiry must be between 1 minute and 7 days');
  }
  if (randomness != null && randomness.wrapNonces.length != recipients.length) {
    throw ArgumentError('one wrap nonce per recipient');
  }
  Envelope.checkLabel(label);

  final created = truncateToSeconds(now ?? DateTime.now().toUtc());
  final expires = created.add(ttl);
  final id = newUlid(created, randomness: randomness?.ulid);
  final from = EnvelopeSender(
    github: senderGithub,
    device: (await sender.fingerprint()).id,
  );

  final ephPriv = randomness?.ephemeralPrivate ?? randomBytes(keyLength);
  final epk = await x25519PublicKey(ephPriv);
  final contentKey = randomness?.contentKey ?? randomBytes(keyLength);

  final entries = <RecipientEntry>[];
  for (var i = 0; i < recipients.length; i++) {
    final r = recipients[i];
    final device = (await r.keys.fingerprint()).id;
    final shared = await x25519(ephPriv, r.keys.x25519);
    final wrapKey = await _wrapKey(shared, epk, r.keys.x25519);
    final nonce = randomness?.wrapNonces[i] ?? randomBytes(xNonceLength);
    entries.add(RecipientEntry(
      github: r.github,
      device: device,
      nonce: nonce,
      wrappedKey: await xchachaSeal(
        key: wrapKey,
        nonce: nonce,
        plaintext: contentKey,
        aad: wrapAad(id, r.github, device),
      ),
    ));
  }

  final payloadNonce = randomness?.payloadNonce ?? randomBytes(xNonceLength);
  final header = Envelope.headerJson(
    id: id,
    from: from,
    created: created,
    expires: expires,
    label: label,
    epk: epk,
    recipients: entries,
    nonce: payloadNonce,
  );
  final ciphertext = await xchachaSeal(
    key: contentKey,
    nonce: payloadNonce,
    plaintext: pad(payload.encode()),
    aad: await Envelope.headerHash(header),
  );
  final sig = await signWithContext(
    sender,
    SigningContext.envelope,
    Envelope.signedBytes(header, ciphertext),
  );

  final env = Envelope(
    id: id,
    from: from,
    created: created,
    expires: expires,
    label: label,
    epk: epk,
    recipients: entries,
    nonce: payloadNonce,
    ciphertext: ciphertext,
    sig: sig,
  );
  final size = utf8Bytes(env.encode()).length;
  if (size > EnvelopeLimits.maxBytes) {
    throw LimitException(
      'envelope would be $size bytes; the limit is 64 KB. '
      'Send fewer variables or to fewer devices.',
    );
  }
  return env;
}

/// The result of [openEnvelope].
final class OpenedEnvelope {
  const OpenedEnvelope(this.envelope, this.payload);

  final Envelope envelope;
  final Payload payload;
}

/// Verifies and decrypts [envelope] for this device.
///
/// [senderKeys] must be the keys of `envelope.from.device`, verified for
/// `envelope.from.github` against GitHub or pinned. The signature is checked
/// before anything is decrypted.
///
/// Replay protection (rejecting message ids seen before) needs persistent
/// state and is the caller's job.
Future<OpenedEnvelope> openEnvelope(
  Envelope envelope, {
  required DeviceKeyPair recipient,
  required String recipientGithub,
  required PublicDeviceKeys senderKeys,
  DateTime? now,
}) async {
  await envelope.verifySender(senderKeys);

  final t = (now ?? DateTime.now()).toUtc();
  if (t.isAfter(envelope.expires)) {
    throw ExpiredException(
      'message ${envelope.id} expired at ${formatTimestamp(envelope.expires)}',
    );
  }
  if (envelope.created.isAfter(t.add(EnvelopeLimits.maxClockSkew))) {
    throw const VerificationException(
      'message claims to be created in the future; check your clock',
    );
  }

  final myGithub = normalizeGithubUsername(recipientGithub);
  final myDevice = (await recipient.fingerprint()).id;
  final matches = envelope.recipients.where((r) => r.device == myDevice);
  if (matches.isEmpty) {
    throw NotARecipientException(
      'message ${envelope.id} is not addressed to this device ($myDevice)',
    );
  }
  final entry = matches.single;
  if (entry.github != myGithub) {
    throw VerificationException(
      'this device is listed under ${entry.github}, not $myGithub',
    );
  }

  final shared = await recipient.agree(envelope.epk);
  final wrapKey =
      await _wrapKey(shared, envelope.epk, recipient.publicKeys.x25519);
  final contentKey = await xchachaOpen(
    key: wrapKey,
    nonce: entry.nonce,
    sealed: entry.wrappedKey,
    aad: wrapAad(envelope.id, entry.github, entry.device),
  );
  final padded = await xchachaOpen(
    key: contentKey,
    nonce: envelope.nonce,
    sealed: envelope.ciphertext,
    aad: await Envelope.headerHash(envelope.header),
  );
  return OpenedEnvelope(envelope, Payload.decode(unpad(padded)));
}
