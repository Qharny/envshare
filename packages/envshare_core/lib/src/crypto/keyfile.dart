import 'dart:typed_data';

import '../encoding.dart';
import '../errors.dart';
import 'primitives.dart';

/// Argon2id cost for deriving the identity-file key from a passphrase.
final class Argon2Params {
  const Argon2Params({
    required this.memoryKiB,
    required this.iterations,
    required this.parallelism,
  });

  /// About 0.65 s in a compiled binary on a 2026 laptop-class CPU.
  static const standard =
      Argon2Params(memoryKiB: 64 * 1024, iterations: 3, parallelism: 1);

  final int memoryKiB;
  final int iterations;
  final int parallelism;

  /// Upper bounds accepted when opening a file, so a corrupted or hostile
  /// file cannot make envshare allocate gigabytes or spin for minutes.
  void checkBounds() {
    if (memoryKiB < 8 ||
        memoryKiB > 1024 * 1024 ||
        iterations < 1 ||
        iterations > 20 ||
        parallelism < 1 ||
        parallelism > 16) {
      throw const EnvshareFormatException('Argon2id parameters out of range');
    }
  }

  Map<String, Object?> toJson() =>
      {'m': memoryKiB, 't': iterations, 'p': parallelism};
}

/// The on-disk wrapper for identity.json's secret part.
///
/// ```json
/// {"ciphertext":"…","kdf":{"alg":"argon2id","m":65536,"p":1,"salt":"…","t":3},"nonce":"…","v":1}
/// ```
///
/// The key is Argon2id(passphrase, salt); the data is sealed with
/// XChaCha20-Poly1305 and the canonical JSON of `{"kdf":…,"v":1}` as
/// associated data, so the cost parameters cannot be lowered without
/// detection. With `--no-passphrase` (CI machines) the file is
/// `{"kdf":{"alg":"none"},"plaintext":"…","v":1}` and protection rests on
/// file permissions alone.
abstract final class KeyFile {
  static const version = 1;

  static Future<String> seal(
    List<int> secret, {
    required String? passphrase,
    Argon2Params params = Argon2Params.standard,
    List<int>? salt,
    List<int>? nonce,
  }) async {
    if (passphrase == null) {
      return canonicalJson({
        'v': version,
        'kdf': {'alg': 'none'},
        'plaintext': b64(secret),
      });
    }
    if (passphrase.isEmpty) {
      throw ArgumentError('use passphrase: null for no passphrase');
    }
    params.checkBounds();
    final s = salt ?? randomBytes(16);
    final n = nonce ?? randomBytes(xNonceLength);
    final kdf = {'alg': 'argon2id', ...params.toJson(), 'salt': b64(s)};
    final key = await _derive(passphrase, s, params);
    final sealed = await xchachaSeal(
      key: key,
      nonce: n,
      plaintext: secret,
      aad: utf8Bytes(canonicalJson({'v': version, 'kdf': kdf})),
    );
    return canonicalJson({
      'v': version,
      'kdf': kdf,
      'nonce': b64(n),
      'ciphertext': b64(sealed),
    });
  }

  /// Whether opening [text] needs a passphrase.
  static bool needsPassphrase(String text) {
    final j = decodeJsonObject(text, what: 'identity file');
    final kdf = j.field<Map<String, Object?>>('kdf');
    return kdf['alg'] != 'none';
  }

  /// Throws [DecryptionException] for a wrong passphrase.
  static Future<Uint8List> open(String text, {String? passphrase}) async {
    final j = decodeJsonObject(text, what: 'identity file');
    if (j.field<int>('v') != version) {
      throw const EnvshareFormatException('unsupported identity file version');
    }
    final kdf = j.field<Map<String, Object?>>('kdf');
    final alg = kdf.field<String>('alg', context: 'kdf');
    if (alg == 'none') {
      j.onlyFields({'v', 'kdf', 'plaintext'}, what: 'identity file');
      return b64Decode(j.field<String>('plaintext'), field: 'plaintext');
    }
    if (alg != 'argon2id') {
      throw EnvshareFormatException('unknown kdf "$alg"');
    }
    if (passphrase == null) {
      throw const DecryptionException('a passphrase is required');
    }
    j.onlyFields({'v', 'kdf', 'nonce', 'ciphertext'}, what: 'identity file');
    kdf.onlyFields({'alg', 'm', 't', 'p', 'salt'}, what: 'kdf');
    final params = Argon2Params(
      memoryKiB: kdf.field<int>('m', context: 'kdf'),
      iterations: kdf.field<int>('t', context: 'kdf'),
      parallelism: kdf.field<int>('p', context: 'kdf'),
    )..checkBounds();
    final salt =
        b64Decode(kdf.field<String>('salt', context: 'kdf'), field: 'kdf.salt');
    final key = await _derive(passphrase, salt, params);
    try {
      return await xchachaOpen(
        key: key,
        nonce: b64Decode(j.field<String>('nonce'),
            field: 'nonce', length: xNonceLength),
        sealed: b64Decode(j.field<String>('ciphertext'), field: 'ciphertext'),
        aad: utf8Bytes(canonicalJson({'v': version, 'kdf': kdf})),
      );
    } on DecryptionException {
      throw const DecryptionException(
        'wrong passphrase, or the identity file is damaged',
      );
    }
  }

  static Future<Uint8List> _derive(
    String passphrase,
    List<int> salt,
    Argon2Params p,
  ) =>
      argon2id(
        password: utf8Bytes(passphrase),
        salt: salt,
        memoryKiB: p.memoryKiB,
        iterations: p.iterations,
        parallelism: p.parallelism,
      );
}
