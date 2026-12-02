import 'dart:typed_data';

import '../crypto/keys.dart';
import '../crypto/primitives.dart';
import '../encoding.dart';
import '../errors.dart';

/// Relay request authentication (design doc, "Request authentication").
///
/// Header: `Authorization: envshare device=<id>, ts=<unix seconds>, sig=<b64>`
///
/// The signature is Ed25519 with context `envshare-request-v1` over
///
/// ```text
/// <METHOD>\n<path with query>\n<ts>\n<hex SHA-256 of body>
/// ```
///
/// The fields are newline-separated rather than simply concatenated, so that
/// no two different requests produce the same bytes. Replay protection
/// (remembering recent signatures) is the relay's job.
final class RequestAuth {
  RequestAuth(
      {required this.deviceId,
      required this.timestamp,
      required this.signature}) {
    if (!Fingerprint.isId(deviceId)) {
      throw const EnvshareFormatException('device must be a fingerprint id');
    }
    if (signature.length != signatureLength) {
      throw const EnvshareFormatException('signature must be 64 bytes');
    }
  }

  static const scheme = 'envshare';
  static const maxSkew = Duration(minutes: 5);

  final String deviceId;

  /// Unix seconds.
  final int timestamp;
  final Uint8List signature;

  String toHeader() =>
      '$scheme device=$deviceId, ts=$timestamp, sig=${b64(signature)}';

  static final _header = RegExp(
    r'^envshare device=([0-9A-F]{20}), ts=(0|[1-9][0-9]{0,11}), '
    r'sig=([A-Za-z0-9+/]{86}==)$',
  );

  static RequestAuth parseHeader(String value) {
    final m = _header.firstMatch(value);
    if (m == null) {
      throw const EnvshareFormatException('malformed Authorization header');
    }
    return RequestAuth(
      deviceId: m.group(1)!,
      timestamp: int.parse(m.group(2)!),
      signature: b64Decode(m.group(3)!, field: 'sig', length: 64),
    );
  }

  static Future<Uint8List> signingBytes({
    required String method,
    required String path,
    required int timestamp,
    required List<int> body,
  }) async {
    if (method != method.toUpperCase() || method.isEmpty) {
      throw ArgumentError('method must be uppercase');
    }
    if (!path.startsWith('/') || path.contains('\n')) {
      throw ArgumentError('path must start with / and be a single line');
    }
    return utf8Bytes('$method\n$path\n$timestamp\n${hex(await sha256(body))}');
  }

  /// Signs a request. [path] includes any query string, exactly as sent.
  static Future<RequestAuth> sign(
    DeviceKeyPair keys, {
    required String method,
    required String path,
    List<int> body = const [],
    DateTime? now,
  }) async {
    final ts = (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
    final msg = await signingBytes(
        method: method, path: path, timestamp: ts, body: body);
    return RequestAuth(
      deviceId: (await keys.fingerprint()).id,
      timestamp: ts,
      signature: await signWithContext(keys, SigningContext.request, msg),
    );
  }

  /// Relay side: checks the clock window and the signature against the
  /// registered keys of [deviceId].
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
        method: method, path: path, timestamp: timestamp, body: body);
    if (!await verifyWithContext(
        deviceKeys.ed25519, SigningContext.request, msg, signature)) {
      throw const VerificationException('request signature is invalid');
    }
  }
}
