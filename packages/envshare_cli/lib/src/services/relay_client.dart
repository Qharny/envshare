import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:http/http.dart' as http;

import '../exit_codes.dart';

/// A device row from `GET /v1/users/{github}/devices`. Nothing in it is
/// trusted until the attestation has been checked against GitHub.
class RelayDevice {
  RelayDevice(this.id, this.attestation);
  final String id;
  final Attestation attestation;
}

class RelayRevocation {
  RelayRevocation(this.statement, this.signature);
  final RevocationStatement statement;

  /// Base64 Ed25519 signature, or an armored SSH signature for `revoked-by: ssh`.
  final String signature;
}

class UserDevices {
  UserDevices(this.devices, this.revocations, this.malformed);
  final List<RelayDevice> devices;
  final List<RelayRevocation> revocations;

  /// Rows that failed to parse; reported, never used.
  final List<String> malformed;
}

class InboxItem {
  InboxItem({
    required this.id,
    required this.fromGithub,
    required this.fromDevice,
    required this.label,
    required this.size,
    required this.created,
    required this.expires,
  });

  final String id;
  final String fromGithub;
  final String fromDevice;
  final String? label;
  final int size;
  final DateTime created;
  final DateTime expires;

  Map<String, Object?> toJson() => {
        'id': id,
        'from': {'github': fromGithub, 'device': fromDevice},
        if (label != null) 'label': label,
        'size': size,
        'created': formatTimestamp(created),
        'expires': formatTimestamp(expires),
      };
}

/// Client for the relay HTTP API (docs/PROTOCOL.md §9). Every authenticated
/// request is signed with the device's Ed25519 key.
class RelayClient {
  RelayClient(this.baseUrl, this._http, {this.keys, DateTime Function()? clock})
      : _clock = clock ?? DateTime.now;

  final Uri baseUrl;
  final http.Client _http;
  final DeviceKeyPair? keys;
  final DateTime Function() _clock;

  Future<void> registerDevice(Attestation attestation) async {
    await _send('POST', '/v1/devices',
        body: attestation.toJson(), signed: true);
  }

  Future<UserDevices> userDevices(String github) async {
    final j = await _send(
        'GET', '/v1/users/${normalizeGithubUsername(github)}/devices');
    final devices = <RelayDevice>[];
    final revocations = <RelayRevocation>[];
    final malformed = <String>[];
    for (final d in (j['devices'] as List<Object?>? ?? const [])) {
      try {
        final m = d as Map<String, Object?>;
        devices.add(RelayDevice(m['id'] as String, Attestation.fromJson(m)));
      } on Object catch (e) {
        malformed.add('device: $e');
      }
    }
    for (final r in (j['revocations'] as List<Object?>? ?? const [])) {
      try {
        final m = r as Map<String, Object?>;
        revocations.add(RelayRevocation(
          RevocationStatement.parse(m['statement'] as String),
          m['signature'] as String,
        ));
      } on Object catch (e) {
        malformed.add('revocation: $e');
      }
    }
    return UserDevices(devices, revocations, malformed);
  }

  Future<void> revoke(RevocationStatement statement, String signature) async {
    await _send(
      'POST',
      '/v1/devices/${statement.deviceId}/revoke',
      body: {'statement': statement.toText(), 'signature': signature},
      // Authenticated by the signed statement itself (design doc, HTTP API),
      // so a lost device can be revoked with the SSH key alone.
    );
  }

  Future<void> upload(Envelope envelope) async {
    await _send('POST', '/v1/messages',
        rawBody: envelope.encode(), signed: true);
  }

  Future<List<InboxItem>> inbox() async {
    final j = await _send('GET', '/v1/inbox', signed: true);
    return [
      for (final m in (j['messages'] as List<Object?>? ?? const []))
        _inboxItem(m as Map<String, Object?>),
    ];
  }

  /// The envelope's JSON text, exactly as stored.
  Future<String> download(String id) async =>
      _sendRaw('GET', '/v1/messages/${_id(id)}', signed: true);

  Future<void> ack(String id) =>
      _send('POST', '/v1/messages/${_id(id)}/ack', signed: true);

  Future<void> cancel(String id) =>
      _send('DELETE', '/v1/messages/${_id(id)}', signed: true);

  String _id(String id) {
    if (!RegExp(r'^[0-9A-Za-z]{1,32}$').hasMatch(id)) {
      throw CliException.usage('"$id" is not a message id.');
    }
    return id.toUpperCase();
  }

  InboxItem _inboxItem(Map<String, Object?> m) {
    try {
      final from = m['from'] as Map<String, Object?>;
      return InboxItem(
        id: m['id'] as String,
        fromGithub: from['github'] as String,
        fromDevice: from['device'] as String,
        label: m['label'] as String?,
        size: m['size'] as int,
        created: parseTimestamp(m['created'] as String, field: 'created'),
        expires: parseTimestamp(m['expires'] as String, field: 'expires'),
      );
    } on Object {
      throw CliException.verification(
          'The relay sent a malformed inbox entry.');
    }
  }

  Future<Map<String, Object?>> _send(
    String method,
    String path, {
    Object? body,
    String? rawBody,
    bool signed = false,
  }) async {
    final text = await _sendRaw(method, path,
        body: rawBody ?? (body == null ? null : jsonEncode(body)),
        signed: signed);
    if (text.isEmpty) return const {};
    try {
      return jsonDecode(text) as Map<String, Object?>;
    } on Object {
      throw CliException.verification('The relay sent a malformed response.');
    }
  }

  Future<String> _sendRaw(
    String method,
    String path, {
    String? body,
    bool signed = false,
  }) async {
    final uri = baseUrl.replace(
      path: '${baseUrl.path.replaceAll(RegExp(r'/+$'), '')}$path',
    );
    final bytes = body == null ? const <int>[] : utf8.encode(body);
    final req = http.Request(method, uri)..bodyBytes = bytes;
    if (body != null) req.headers['content-type'] = 'application/json';
    if (signed) {
      final k = keys;
      if (k == null) throw StateError('signed request without device keys');
      final auth = await RequestAuth.sign(k,
          method: method, path: uri.path, body: bytes, now: _clock());
      req.headers['authorization'] = auth.toHeader();
    }

    final http.StreamedResponse res;
    final String text;
    try {
      res = await _http.send(req).timeout(const Duration(seconds: 30));
      text = await res.stream.bytesToString();
    } on SocketException catch (e) {
      throw CliException.network(
          'Could not reach the relay at $baseUrl: ${e.message}');
    } on http.ClientException catch (e) {
      throw CliException.network(
          'Could not reach the relay at $baseUrl: ${e.message}');
    } on Exception catch (e) {
      throw CliException.network('Could not reach the relay at $baseUrl: $e');
    }
    if (res.statusCode >= 200 && res.statusCode < 300) return text;

    var message = 'relay answered ${res.statusCode}';
    try {
      final err = (jsonDecode(text) as Map)['error'] as Map;
      message = '${err['message']}';
    } on Object {
      // Keep the status-code message.
    }
    throw switch (res.statusCode) {
      400 ||
      413 ||
      422 =>
        CliException.usage('Relay refused the request: $message'),
      401 ||
      403 =>
        CliException.verification('Relay refused the request: $message'),
      404 || 410 => CliException.notFound(message),
      429 => CliException.network('Rate limited by the relay: $message'),
      _ => CliException.network('Relay error: $message'),
    };
  }
}
