import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as io;
import 'package:shelf_router/shelf_router.dart';

class StoredMessage {
  StoredMessage(this.text, this.envelope, this.recipients);
  String text;
  final Envelope envelope;
  final Set<String> recipients;
  final Set<String> acked = {};
}

/// An in-memory relay implementing the v1 HTTP API (docs/PROTOCOL.md §9),
/// with switches that make it misbehave the way a compromised relay could.
class FakeRelay {
  FakeRelay({required this.clock});

  final DateTime Function() clock;
  final devices = <String, Attestation>{}; // id -> attestation
  final revocations = <Map<String, String>>[];
  final messages = <String, StoredMessage>{};

  /// Keep messages after every recipient acked them (replay attack).
  bool keepAfterAck = false;

  late final HttpServer _server;
  Uri get url => Uri.parse('http://127.0.0.1:${_server.port}');

  Future<void> start() async {
    _server = await io.serve(_router.call, InternetAddress.loopbackIPv4, 0);
  }

  Future<void> close() => _server.close(force: true);

  // --- misbehaviour helpers ---------------------------------------------------

  /// Inserts a device row without any checks, as a malicious relay would.
  void injectDevice(String id, Attestation att) => devices[id] = att;

  /// Replaces a stored envelope's text.
  void tamper(String id, String Function(String) change) =>
      messages[id]!.text = change(messages[id]!.text);

  // --- API ----------------------------------------------------------------------

  Router get _router => Router()
    ..post('/v1/devices', _register)
    ..get('/v1/users/<github>/devices', _userDevices)
    ..post('/v1/devices/<id>/revoke', _revoke)
    ..post('/v1/messages', _upload)
    ..get('/v1/inbox', _inbox)
    ..get('/v1/messages/<id>', _download)
    ..post('/v1/messages/<id>/ack', _ack)
    ..delete('/v1/messages/<id>', _cancel);

  Response _err(int status, String code, String message) => Response(status,
      body: jsonEncode({
        'error': {'code': code, 'message': message}
      }),
      headers: {'content-type': 'application/json'});

  Response _json(Object body, [int status = 200]) => Response(status,
      body: jsonEncode(body), headers: {'content-type': 'application/json'});

  /// Verifies the Authorization header. Returns the device id or an error.
  Future<(String?, Response?)> _auth(
    Request req,
    List<int> body, {
    PublicDeviceKeys? keysOverride,
  }) async {
    final header = req.headers['authorization'];
    if (header == null) {
      return (null, _err(401, 'unauthorized', 'missing signature'));
    }
    try {
      final auth = RequestAuth.parseHeader(header);
      final keys = keysOverride ?? devices[auth.deviceId]?.statement.keys;
      if (keys == null) {
        return (null, _err(401, 'unauthorized', 'unknown device'));
      }
      await auth.verify(keys,
          method: req.method,
          path: req.requestedUri.path,
          body: body,
          now: clock());
      return (auth.deviceId, null);
    } on EnvshareException catch (e) {
      return (null, _err(401, 'unauthorized', e.message));
    }
  }

  Future<Response> _register(Request req) async {
    final body = await req.read().expand((b) => b).toList();
    final Attestation att;
    try {
      att = Attestation.fromJson(
          jsonDecode(utf8.decode(body)) as Map<String, Object?>);
    } on Object catch (e) {
      return _err(400, 'bad_request', '$e');
    }
    final (id, error) =
        await _auth(req, body, keysOverride: att.statement.keys);
    if (error != null) return error;
    devices[id!] = att;
    return _json({'id': id}, 201);
  }

  Response _userDevices(Request req, String github) {
    final rows = [
      for (final e in devices.entries)
        if (e.value.statement.github == github)
          {'id': e.key, ...e.value.toJson()},
    ];
    final revs = [
      for (final r in revocations)
        if (RevocationStatement.parse(r['statement']!).github == github) r,
    ];
    return _json({'devices': rows, 'revocations': revs});
  }

  Future<Response> _revoke(Request req, String id) async {
    final j = jsonDecode(await req.readAsString()) as Map<String, Object?>;
    revocations.add({
      'statement': j['statement'] as String,
      'signature': j['signature'] as String,
    });
    return _json({'revoked': id});
  }

  Future<Response> _upload(Request req) async {
    final body = await req.read().expand((b) => b).toList();
    final (device, error) = await _auth(req, body);
    if (error != null) return error;
    final text = utf8.decode(body);
    final Envelope env;
    try {
      env = Envelope.decode(text);
    } on EnvshareException catch (e) {
      return _err(400, 'bad_envelope', e.message);
    }
    if (env.from.device != device) {
      return _err(403, 'forbidden', 'sender device mismatch');
    }
    messages[env.id] =
        StoredMessage(text, env, {for (final r in env.recipients) r.device});
    return _json({'id': env.id}, 201);
  }

  Future<Response> _inbox(Request req) async {
    final (device, error) = await _auth(req, const []);
    if (error != null) return error;
    final now = clock();
    return _json({
      'messages': [
        for (final m in messages.values)
          if (m.recipients.contains(device) &&
              (keepAfterAck || !m.acked.contains(device)) &&
              !m.envelope.expires.isBefore(now))
            {
              'id': m.envelope.id,
              'from': m.envelope.from.toJson(),
              if (m.envelope.label != null) 'label': m.envelope.label,
              'size': utf8.encode(m.text).length,
              'created': formatTimestamp(m.envelope.created),
              'expires': formatTimestamp(m.envelope.expires),
            },
      ],
    });
  }

  Future<Response> _download(Request req, String id) async {
    final (device, error) = await _auth(req, const []);
    if (error != null) return error;
    final m = messages[id];
    if (m == null ||
        !m.recipients.contains(device) ||
        (!keepAfterAck && m.acked.contains(device))) {
      return _err(404, 'not_found', 'no such message');
    }
    return Response.ok(m.text, headers: {'content-type': 'application/json'});
  }

  Future<Response> _ack(Request req, String id) async {
    final (device, error) = await _auth(req, const []);
    if (error != null) return error;
    final m = messages[id];
    if (m == null || !m.recipients.contains(device)) {
      return _err(404, 'not_found', 'no such message');
    }
    m.acked.add(device!);
    if (!keepAfterAck && m.acked.containsAll(m.recipients)) messages.remove(id);
    return Response(204);
  }

  Future<Response> _cancel(Request req, String id) async {
    final (device, error) = await _auth(req, const []);
    if (error != null) return error;
    final m = messages[id];
    if (m == null) return _err(404, 'not_found', 'no such message');
    if (m.envelope.from.device != device) {
      return _err(403, 'forbidden', 'only the sender can cancel');
    }
    messages.remove(id);
    return Response(204);
  }
}
