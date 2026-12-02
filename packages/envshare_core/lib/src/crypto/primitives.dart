/// The only file in envshare_core that talks to the crypto library.
///
/// Everything else goes through these functions, so switching from
/// `cryptography` to `cryptography_plus` or to libsodium over FFI (an open
/// question in the design doc) touches this file alone. The test vectors in
/// test/primitives_test.dart pin the behaviour any replacement must match.
library;

import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;

import '../encoding.dart';
import '../errors.dart';

const int keyLength = 32;
const int xNonceLength = 24;
const int tagLength = 16;
const int signatureLength = 64;

final _x25519 = c.X25519();
final _ed25519 = c.Ed25519();
final _aead = c.Xchacha20.poly1305Aead();
final _sha256 = c.Sha256();

// --- X25519 -----------------------------------------------------------------

/// X25519 public key for a 32-byte private key (clamped as in RFC 7748).
Future<Uint8List> x25519PublicKey(List<int> privateKey) async {
  _checkLength(privateKey, keyLength, 'X25519 private key');
  final kp = await _x25519.newKeyPairFromSeed(privateKey);
  final pk = await kp.extractPublicKey();
  return Uint8List.fromList(pk.bytes);
}

/// X25519 shared secret. Throws [VerificationException] when the result is
/// all zeros, which happens only for low-order public keys that an attacker
/// would supply to force a known secret.
Future<Uint8List> x25519(List<int> privateKey, List<int> publicKey) async {
  _checkLength(privateKey, keyLength, 'X25519 private key');
  _checkLength(publicKey, keyLength, 'X25519 public key');
  final kp = await _x25519.newKeyPairFromSeed(privateKey);
  final secret = await _x25519.sharedSecretKey(
    keyPair: kp,
    remotePublicKey: c.SimplePublicKey(publicKey, type: c.KeyPairType.x25519),
  );
  final bytes = Uint8List.fromList(await secret.extractBytes());
  if (bytes.every((b) => b == 0)) {
    throw const VerificationException('X25519 public key has low order');
  }
  return bytes;
}

// --- Ed25519 ----------------------------------------------------------------

/// Ed25519 public key for a 32-byte seed (RFC 8032 private key).
Future<Uint8List> ed25519PublicKey(List<int> seed) async {
  _checkLength(seed, keyLength, 'Ed25519 seed');
  final kp = await _ed25519.newKeyPairFromSeed(seed);
  final pk = await kp.extractPublicKey();
  return Uint8List.fromList(pk.bytes);
}

Future<Uint8List> ed25519Sign(List<int> seed, List<int> message) async {
  _checkLength(seed, keyLength, 'Ed25519 seed');
  final kp = await _ed25519.newKeyPairFromSeed(seed);
  final sig = await _ed25519.sign(message, keyPair: kp);
  return Uint8List.fromList(sig.bytes);
}

Future<bool> ed25519Verify(
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) async {
  if (publicKey.length != keyLength || signature.length != signatureLength) {
    return false;
  }
  return _ed25519.verify(
    message,
    signature: c.Signature(
      signature,
      publicKey: c.SimplePublicKey(publicKey, type: c.KeyPairType.ed25519),
    ),
  );
}

// --- XChaCha20-Poly1305 -------------------------------------------------------

/// Returns ciphertext followed by the 16-byte Poly1305 tag (the libsodium
/// "combined" layout).
Future<Uint8List> xchachaSeal({
  required List<int> key,
  required List<int> nonce,
  required List<int> plaintext,
  List<int> aad = const [],
}) async {
  _checkLength(key, keyLength, 'XChaCha20 key');
  _checkLength(nonce, xNonceLength, 'XChaCha20 nonce');
  final box = await _aead.encrypt(
    plaintext,
    secretKey: c.SecretKeyData(key),
    nonce: nonce,
    aad: aad,
  );
  return concatBytes([box.cipherText, box.mac.bytes]);
}

/// Inverse of [xchachaSeal]. Throws [DecryptionException] on any failure.
Future<Uint8List> xchachaOpen({
  required List<int> key,
  required List<int> nonce,
  required List<int> sealed,
  List<int> aad = const [],
}) async {
  _checkLength(key, keyLength, 'XChaCha20 key');
  _checkLength(nonce, xNonceLength, 'XChaCha20 nonce');
  if (sealed.length < tagLength) {
    throw const DecryptionException('ciphertext is too short');
  }
  final split = sealed.length - tagLength;
  try {
    final clear = await _aead.decrypt(
      c.SecretBox(
        sealed.sublist(0, split),
        nonce: nonce,
        mac: c.Mac(sealed.sublist(split)),
      ),
      secretKey: c.SecretKeyData(key),
      aad: aad,
    );
    return Uint8List.fromList(clear);
  } on c.SecretBoxAuthenticationError {
    throw const DecryptionException('authentication failed');
  }
}

// --- Hashing and KDFs -----------------------------------------------------------

Future<Uint8List> sha256(List<int> data) async {
  final h = await _sha256.hash(data);
  return Uint8List.fromList(h.bytes);
}

/// HKDF-SHA256 (RFC 5869).
Future<Uint8List> hkdfSha256({
  required List<int> ikm,
  required List<int> salt,
  required List<int> info,
  int length = keyLength,
}) async {
  final hkdf = c.Hkdf(hmac: c.Hmac.sha256(), outputLength: length);
  final key = await hkdf.deriveKey(
    secretKey: c.SecretKeyData(ikm),
    nonce: salt,
    info: info,
  );
  return Uint8List.fromList(await key.extractBytes());
}

/// Argon2id version 0x13 (RFC 9106). [memoryKiB] is in 1 KiB blocks.
Future<Uint8List> argon2id({
  required List<int> password,
  required List<int> salt,
  required int memoryKiB,
  required int iterations,
  required int parallelism,
  int length = keyLength,
  List<int> secret = const [],
  List<int> associatedData = const [],
}) async {
  final kdf = c.Argon2id(
    parallelism: parallelism,
    memory: memoryKiB,
    iterations: iterations,
    hashLength: length,
  );
  final key = await kdf.deriveKey(
    secretKey: c.SecretKeyData(password),
    nonce: salt,
    optionalSecret: secret,
    associatedData: associatedData,
  );
  return Uint8List.fromList(await key.extractBytes());
}

void _checkLength(List<int> bytes, int length, String what) {
  if (bytes.length != length) {
    throw ArgumentError('$what must be $length bytes, got ${bytes.length}');
  }
}
