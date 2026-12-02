// Published test vectors for every primitive envshare uses. libsodium passes
// the same vectors, so a crypto backend that passes them interoperates with
// it. Any replacement backend must keep this file green unchanged.
import 'dart:convert';

import 'package:envshare_core/src/crypto/primitives.dart';
import 'package:envshare_core/src/encoding.dart';
import 'package:envshare_core/src/errors.dart';
import 'package:test/test.dart';

void main() {
  group('X25519 (RFC 7748 section 6.1)', () {
    const alicePriv =
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a';
    const alicePub =
        '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';
    const bobPriv =
        '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb';
    const bobPub =
        'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f';
    const shared =
        '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';

    test('public keys', () async {
      expect(hex(await x25519PublicKey(hexDecode(alicePriv))), alicePub);
      expect(hex(await x25519PublicKey(hexDecode(bobPriv))), bobPub);
    });

    test('shared secret, both directions', () async {
      expect(
          hex(await x25519(hexDecode(alicePriv), hexDecode(bobPub))), shared);
      expect(
          hex(await x25519(hexDecode(bobPriv), hexDecode(alicePub))), shared);
    });

    test('rejects a low-order public key', () async {
      final zero = List.filled(32, 0);
      expect(
        () => x25519(hexDecode(alicePriv), zero),
        throwsA(isA<VerificationException>()),
      );
    });
  });

  group('Ed25519 (RFC 8032 section 7.1, test 1)', () {
    const seed =
        '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
    const pub =
        'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
    const sig =
        'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
        '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';

    test('public key and deterministic signature', () async {
      expect(hex(await ed25519PublicKey(hexDecode(seed))), pub);
      expect(hex(await ed25519Sign(hexDecode(seed), const [])), sig);
    });

    test('verify accepts the vector and rejects changes', () async {
      expect(await ed25519Verify(hexDecode(pub), const [], hexDecode(sig)),
          isTrue);
      expect(await ed25519Verify(hexDecode(pub), const [0], hexDecode(sig)),
          isFalse);
      final bad = hexDecode(sig)..[0] ^= 1;
      expect(await ed25519Verify(hexDecode(pub), const [], bad), isFalse);
      expect(await ed25519Verify(hexDecode(pub), const [], bad.sublist(1)),
          isFalse);
    });
  });

  test('HKDF-SHA256 (RFC 5869 test case 1)', () async {
    final okm = await hkdfSha256(
      ikm: List.filled(22, 0x0b),
      salt: hexDecode('000102030405060708090a0b0c'),
      info: hexDecode('f0f1f2f3f4f5f6f7f8f9'),
      length: 42,
    );
    expect(
      hex(okm),
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
      '34007208d5b887185865',
    );
  });

  group('XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03 A.3.1)', () {
    final key = hexDecode(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    final nonce = hexDecode('404142434445464748494a4b4c4d4e4f5051525354555657');
    final aad = hexDecode('50515253c0c1c2c3c4c5c6c7');
    final plaintext = utf8.encode(
      "Ladies and Gentlemen of the class of '99: If I could offer you only "
      'one tip for the future, sunscreen would be it.',
    );
    const expected =
        'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb'
        '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452'
        '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9'
        '21f9664c97637da9768812f615c68b13b52e'
        'c0875924c1c7987947deafd8780acf49';

    test('seal', () async {
      final sealed = await xchachaSeal(
          key: key, nonce: nonce, plaintext: plaintext, aad: aad);
      expect(hex(sealed), expected);
    });

    test('open, and fail on any change', () async {
      final sealed = hexDecode(expected);
      expect(
        await xchachaOpen(key: key, nonce: nonce, sealed: sealed, aad: aad),
        plaintext,
      );
      expect(
        () => xchachaOpen(key: key, nonce: nonce, sealed: sealed),
        throwsA(isA<DecryptionException>()),
      );
      final flipped = hexDecode(expected)..[5] ^= 0x80;
      expect(
        () => xchachaOpen(key: key, nonce: nonce, sealed: flipped, aad: aad),
        throwsA(isA<DecryptionException>()),
      );
    });
  });

  test('Argon2id (RFC 9106 section 5.3)', () async {
    final tag = await argon2id(
      password: List.filled(32, 0x01),
      salt: List.filled(16, 0x02),
      secret: List.filled(8, 0x03),
      associatedData: List.filled(12, 0x04),
      memoryKiB: 32,
      iterations: 3,
      parallelism: 4,
    );
    expect(
      hex(tag),
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    );
  });

  test('SHA-256 ("abc", FIPS 180-2)', () async {
    expect(
      hex(await sha256(utf8.encode('abc'))),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
}
