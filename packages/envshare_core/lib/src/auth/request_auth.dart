import 'dart:typed_data';

import '../crypto/keys.dart';
import '../crypto/primitives.dart';
import '../encoding.dart';
import '../errors.dart';

/// Relay request authentication (design doc, "Request authentication").
///
/// Header:
/// `Authorization: envshare device=<id>, ts=<unix seconds>, nonce=<b64>, sig=<b64>`
///
/// The signature is Ed25519 with context `envshare-request-v1` over
///
/// ```text
/// <METHOD>\n<path with query>\n<ts>\n<nonce>\n<hex SHA-256 of body>
/// ```
///
/// The fields are newline-separated rather than simply concatenated, so that
/// no two different requests produce the same bytes. The random 16-byte nonce
/// makes every signature unique even for identical requests in the same
/// second, so the relay can reject any signature it has seen before (replay
/// protection) without refusing a legitimate retry.
final class RequestAuth {
  RequestAuth({
    required this.deviceId,
    required this.timestamp,
    required List<int> nonce,
    required this.signature,
  }) : nonce = Uint8List.fromList(nonce) {
    if (!Fingerprint.isId(deviceId)) {
      throw const EnvshareFormatException('device must be a fingerprint id');
    }
    if (this.nonce.length != nonceLength) {
      throw const EnvshareFormatException('nonce must be 16 bytes');
    }
    if (signature.length != signatureLength) {
      throw const EnvshareFormatException('signature must be 64 bytes');
    }
  }

  static const scheme = 'envshare';
  static const maxSkew = Duration(minutes: 5);
  static const nonceLength = 16;

  final String deviceId;

  /// Unix seconds.
  final int timestamp;
  final Uint8List nonce;
  final Uint8List signature;

  String toHeader() => '$scheme device=$deviceId, ts=$timestamp, '
      'nonce=${b64(nonce)}, sig=${b64(signature)}';

  static final _header = RegExp(
    r'^envshare device=([0-9A-F]{20}), ts=(0|[1-9][0-9]{0,11}), '
    r'nonce=([A-Za-z0-9+/]{22}==), sig=([A-Za-z0-9+/]{86}==)$',
  );

  static RequestAuth parseHeader(String value) {
    final m = _header.firstMatch(value);
    if (m == null) {
      throw const EnvshareFormatException('malformed Authorization header');
    }
    return RequestAuth(
      deviceId: m.group(1)!,
      timestamp: int.parse(m.group(2)!),
      nonce: b64Decode(m.group(3)!, field: 'nonce', length: nonceLength),
      signature: b64Decode(m.group(4)!, field: 'sig', length: 64),
    );
  }

  static Future<Uint8List> signingBytes({
    required String method,
    required String path,
    required int timestamp,
    required List<int> nonce,
    required List<int> body,
  }) async {
    if (method != method.toUpperCase() || method.isEmpty) {
      throw ArgumentError('method must be uppercase');
    }
    if (!path.startsWith('/') || path.contains('\n')) {
      throw ArgumentError('path must start with / and be a single line');
    }
    return utf8Bytes(
      '$method\n$path\n$timestamp\n${b64(nonce)}\n${hex(await sha256(body))}',
    );
  }

  /// Signs a request. [path] includes any query string, exactly as sent.
  static Future<RequestAuth> sign(
    DeviceKeyPair keys, {
    required String method,
    required String path,
    List<int> body = const [],
    DateTime? now,
    List<int>? nonce,
  }) async {
    final ts = (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
    final n = nonce ?? randomBytes(nonceLength);
    final msg = await signingBytes(
        method: method, path: path, timestamp: ts, nonce: n, body: body);
    return RequestAuth(
      deviceId: (await keys.fingerprint()).id,
      timestamp: ts,
      nonce: n,
      signature: await signWithContext(keys, SigningContext.request, msg),
    );
  }

  /// Relay side: checks the clock window and the signature against the
  /// registered keys of [deviceId]. The relay must also reject a
  /// [signature] it has accepted before.
  Future<void> verify(
    PublicDeviceKeys deviceKeys, {
    required String method,
    required String path,
    List<int> body = const [],
    DateTime? now,
  }) async {
    final nowS = (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
    if ((nowS - timestamp).abs() > maxSkew.inSeconds) {
      throw const VerificationException('request timestamp is too far off');
    }
    if ((await deviceKeys.fingerprint()).id != deviceId) {
      throw const VerificationException('keys do not match device id');
    }
    final msg = await signingBytes(
        method: method,
        path: path,
        timestamp: timestamp,
        nonce: nonce,
        body: body);
    if (!await verifyWithContext(
        deviceKeys.ed25519, SigningContext.request, msg, signature)) {
      throw const VerificationException('request signature is invalid');
    }
  }
}
