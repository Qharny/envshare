import 'dart:typed_data';

import '../encoding.dart';
import '../errors.dart';
import 'primitives.dart';

/// Length of a fingerprint in bytes; shown as 5 groups of 4 hex digits.
const int fingerprintLength = 10;

/// The public half of a device identity, as published in an attestation.
final class PublicDeviceKeys {
  PublicDeviceKeys({required List<int> ed25519, required List<int> x25519})
      : ed25519 = Uint8List.fromList(ed25519),
        x25519 = Uint8List.fromList(x25519) {
    if (this.ed25519.length != keyLength || this.x25519.length != keyLength) {
      throw const EnvshareFormatException('public keys must be 32 bytes');
    }
  }

  /// Signs outgoing messages and relay requests.
  final Uint8List ed25519;

  /// Receives encrypted content keys.
  final Uint8List x25519;

  /// First 10 bytes of SHA-256(ed25519 public ‖ x25519 public).
  Future<Fingerprint> fingerprint() async {
    final digest = await sha256(concatBytes([ed25519, x25519]));
    return Fingerprint(digest.sublist(0, fingerprintLength));
  }

  bool sameAs(PublicDeviceKeys other) =>
      bytesEqual(ed25519, other.ed25519) && bytesEqual(x25519, other.x25519);
}

/// A device fingerprint. [id] (20 uppercase hex digits) names the device in
/// envelopes, relay URLs and the `devices.id` column; [display]
/// (`4F2A-91C3-7B0E-D215-88AF`) is for comparing by voice or in person.
final class Fingerprint {
  Fingerprint(List<int> bytes) : bytes = Uint8List.fromList(bytes) {
    if (this.bytes.length != fingerprintLength) {
      throw const EnvshareFormatException('fingerprint must be 10 bytes');
    }
  }

  /// Accepts the [id] or [display] form, any case, with dashes or spaces.
  factory Fingerprint.parse(String text) {
    final cleaned = text.replaceAll(RegExp(r'[\s-]'), '');
    if (!RegExp(r'^[0-9a-fA-F]{20}$').hasMatch(cleaned)) {
      throw const EnvshareFormatException(
        'a fingerprint is 20 hex digits, like 4F2A-91C3-7B0E-D215-88AF',
      );
    }
    return Fingerprint(hexDecode(cleaned));
  }

  final Uint8List bytes;

  String get id => hex(bytes).toUpperCase();

  String get display {
    final h = id;
    return [for (var i = 0; i < h.length; i += 4) h.substring(i, i + 4)]
        .join('-');
  }

  static bool isId(String s) => RegExp(r'^[0-9A-F]{20}$').hasMatch(s);

  @override
  bool operator ==(Object other) => other is Fingerprint && other.id == id;

  @override
  int get hashCode => id.hashCode;

  @override
  String toString() => display;
}

/// What protocol code needs from a device: its public keys, Ed25519
/// signatures and X25519 agreement. [DeviceKeyPair] holds the private keys in
/// this process; the CLI's key agent implements it without them.
abstract interface class DeviceKeys {
  PublicDeviceKeys get publicKeys;

  Future<Fingerprint> fingerprint();

  /// Raw Ed25519 signature. Callers must prefix a domain-separation context;
  /// use the protocol helpers instead of calling this directly.
  Future<Uint8List> signRaw(List<int> message);

  /// X25519 with this device's receiving key.
  Future<Uint8List> agree(List<int> remotePublic);
}

/// A device's private keys. The CLI stores [toJson] inside the
/// passphrase-protected identity file (see `KeyFile`).
final class DeviceKeyPair implements DeviceKeys {
  DeviceKeyPair._(this._ed25519Seed, this._x25519Private, this.publicKeys);

  /// Generates fresh keys from the system's secure random source.
  static Future<DeviceKeyPair> generate() =>
      fromSecrets(ed25519Seed: randomBytes(32), x25519Private: randomBytes(32));

  static Future<DeviceKeyPair> fromSecrets({
    required List<int> ed25519Seed,
    required List<int> x25519Private,
  }) async {
    final seed = Uint8List.fromList(ed25519Seed);
    final xPriv = Uint8List.fromList(x25519Private);
    final pub = PublicDeviceKeys(
      ed25519: await ed25519PublicKey(seed),
      x25519: await x25519PublicKey(xPriv),
    );
    return DeviceKeyPair._(seed, xPriv, pub);
  }

  final Uint8List _ed25519Seed;
  final Uint8List _x25519Private;
  @override
  final PublicDeviceKeys publicKeys;

  @override
  Future<Fingerprint> fingerprint() => publicKeys.fingerprint();

  @override
  Future<Uint8List> signRaw(List<int> message) =>
      ed25519Sign(_ed25519Seed, message);

  @override
  Future<Uint8List> agree(List<int> remotePublic) =>
      x25519(_x25519Private, remotePublic);

  Map<String, Object?> toJson() => {
        'ed25519_seed': b64(_ed25519Seed),
        'x25519_private': b64(_x25519Private),
      };

  static Future<DeviceKeyPair> fromJson(Map<String, Object?> json) {
    json.onlyFields({'ed25519_seed', 'x25519_private'}, what: 'device keys');
    return fromSecrets(
      ed25519Seed: b64Decode(
        json.field<String>('ed25519_seed'),
        field: 'ed25519_seed',
        length: 32,
      ),
      x25519Private: b64Decode(
        json.field<String>('x25519_private'),
        field: 'x25519_private',
        length: 32,
      ),
    );
  }
}

/// Every Ed25519 signature envshare makes covers `context ‖ 0x0A ‖ message`.
/// One device key signs envelopes, relay requests and revocations, and the
/// context strings keep a signature for one from being replayed as another.
abstract final class SigningContext {
  static const envelope = 'envshare-envelope-v1';
  static const request = 'envshare-request-v1';
  static const revocation = 'envshare-revoke-v1';

  /// The CLI's local pin file (known_keys.json), signed by the device itself.
  static const knownKeys = 'envshare-known-keys-v1';

  /// The CLI's local team file (teams.json), signed by the device itself.
  static const teams = 'envshare-teams-v1';
}

Uint8List contextMessage(String context, List<int> message) => concatBytes([
      utf8Bytes(context),
      const [0x0a],
      message
    ]);

Future<Uint8List> signWithContext(
  DeviceKeys keys,
  String context,
  List<int> message,
) =>
    keys.signRaw(contextMessage(context, message));

Future<bool> verifyWithContext(
  List<int> ed25519Public,
  String context,
  List<int> message,
  List<int> signature,
) =>
    ed25519Verify(ed25519Public, contextMessage(context, message), signature);
