import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';

import 'auth/github.dart';
import 'rate_limit.dart';
import 'store.dart';

/// An error returned to the client as
/// `{"error": {"code": …, "message": …}}`.
class ApiError implements Exception {
  ApiError(this.status, this.code, this.message);
  final int status;
  final String code;
  final String message;
}

/// The relay's HTTP API (docs/PROTOCOL.md §9).
///
/// The relay checks what it cheaply can, to keep junk and abuse out, but its
/// checks protect nobody's secrets: clients verify every key against GitHub
/// and every envelope signature themselves.
class Relay {
  Relay({
    required this.store,
    required this.github,
    required this.ssh,
    this.limits = const RateLimits(),
    this.trustProxy = false,
    this.checkGithubOnRegister = true,
    DateTime Function()? clock,
    void Function(String)? log,
  })  : _clock = clock ?? DateTime.now,
        _log = log ?? ((_) {});

  final RelayStore store;
  final GithubKeys github;
  final SshVerifier ssh;
  final RateLimits limits;

  /// Read the client IP from X-Forwarded-For (only behind a trusted proxy).
  final bool trustProxy;

  /// Verify attestations against github.com before accepting a device.
  final bool checkGithubOnRegister;
  final DateTime Function() _clock;
  final void Function(String) _log;
  final _limiter = RateLimiter();

  static const _maxSmallBody = 16 * 1024;

  /// How long a request signature is remembered: longer than the ±5 minute
  /// window in which it is accepted.
  static const _signatureMemory = Duration(minutes: 11);

  DateTime _now() => _clock().toUtc();

  Handler get handler => const Pipeline()
      .addMiddleware(_errors)
      .addMiddleware(_ipLimit)
      .addHandler(_router.call);

  Router get _router => Router(
      notFoundHandler: (_) => _error(404, 'not_found', 'No such endpoint.'))
    ..get('/healthz', _health)
    ..post('/v1/devices', _register)
    ..get('/v1/users/<github>/devices', _userDevices)
    ..post('/v1/devices/<id>/revoke', _revoke)
    ..post('/v1/messages', _upload)
    ..get('/v1/inbox', _inbox)
    ..get('/v1/messages/<id>', _download)
    ..post('/v1/messages/<id>/ack', _ack)
    ..delete('/v1/messages/<id>', _cancel);

  /// Deletes expired messages and stale state. Run every minute.
  Future<int> purge() async {
    final now = _now();
    _limiter.prune(now);
    return store.purgeExpired(now);
  }

  Timer startPurgeJob({Duration every = const Duration(minutes: 1)}) =>
      Timer.periodic(every, (_) async {
        try {
          final n = await purge();
          if (n > 0) _log('purged $n expired message(s)');
        } on Object catch (e) {
          _log('purge failed: $e');
        }
      });

  // --- middleware -------------------------------------------------------------

  Handler _errors(Handler inner) => (req) async {
        try {
          return await inner(req);
        } on ApiError catch (e) {
          return _error(e.status, e.code, e.message);
        } on Object catch (e, st) {
          _log(
              'internal error on ${req.method} ${req.requestedUri.path}: $e\n$st');
          return _error(500, 'internal', 'Internal error.');
        }
      };

  Handler _ipLimit(Handler inner) => (req) {
        if (!_limiter.allow(
            'ip:${_clientIp(req)}', limits.requestsPerIp, _now())) {
          throw ApiError(429, 'rate_limited', 'Too many requests; slow down.');
        }
        return inner(req);
      };

  String _clientIp(Request req) {
    if (trustProxy) {
      final fwd = req.headers['x-forwarded-for'];
      if (fwd != null && fwd.isNotEmpty) return fwd.split(',').first.trim();
    }
    final info = req.context['shelf.io.connection_info'];
    return info is HttpConnectionInfo ? info.remoteAddress.address : 'unknown';
  }

  // --- helpers ------------------------------------------------------------------

  static Response _json(Object body, [int status = 200]) => Response(
        status,
        body: jsonEncode(body),
        headers: {'content-type': 'application/json'},
      );

  static Response _error(int status, String code, String message) => _json({
        'error': {'code': code, 'message': message}
      }, status);

  static Future<List<int>> _body(Request req, int max) async {
    final declared = req.contentLength;
    if (declared != null && declared > max) {
      throw ApiError(
          413, 'too_large', 'Request body is larger than $max bytes.');
    }
    final out = <int>[];
    await for (final chunk in req.read()) {
      out.addAll(chunk);
      if (out.length > max) {
        throw ApiError(
            413, 'too_large', 'Request body is larger than $max bytes.');
      }
    }
    return out;
  }

  static Map<String, Object?> _jsonBody(List<int> body) {
    try {
      final v = jsonDecode(utf8.decode(body));
      if (v is Map<String, Object?>) return v;
    } on FormatException {
      // fall through
    }
    throw ApiError(400, 'bad_request', 'Body must be a JSON object.');
  }

  /// Checks the Authorization header (docs/PROTOCOL.md §7) and that the
  /// signature has not been used before. Returns the device.
  ///
  /// [registering] supplies the keys for a device that is not stored yet.
  Future<DeviceRecord> _authenticate(
    Request req,
    List<int> body, {
    PublicDeviceKeys? registering,
  }) async {
    final header = req.headers['authorization'];
    if (header == null) {
      throw ApiError(401, 'unauthenticated', 'Missing Authorization header.');
    }
    final RequestAuth auth;
    try {
      auth = RequestAuth.parseHeader(header);
    } on EnvshareException catch (e) {
      throw ApiError(401, 'unauthenticated', e.message);
    }
    final DeviceRecord? stored =
        registering == null ? await store.device(auth.deviceId) : null;
    if (registering == null) {
      if (stored == null) {
        throw ApiError(
            401, 'unauthenticated', 'Unknown device ${auth.deviceId}.');
      }
      if (stored.revoked) {
        throw ApiError(
            403, 'revoked', 'Device ${auth.deviceId} has been revoked.');
      }
    }
    final keys = registering ??
        PublicDeviceKeys(ed25519: stored!.ed25519, x25519: stored.x25519);
    try {
      await auth.verify(keys,
          method: req.method,
          path: req.requestedUri.path,
          body: body,
          now: _now());
    } on EnvshareException catch (e) {
      throw ApiError(401, 'unauthenticated', e.message);
    }
    final sigHash = await sha256(auth.signature);
    if (!await store.claimSignature(sigHash, _now().add(_signatureMemory))) {
      throw ApiError(401, 'replayed', 'This request was already used.');
    }
    return stored ??
        DeviceRecord(
          id: auth.deviceId,
          github: '',
          ed25519: keys.ed25519,
          x25519: keys.x25519,
          statement: '',
          sshSig: '',
          createdAt: _now(),
        );
  }

  Future<List<SshPublicKey>?> _githubKeys(String user) async {
    try {
      return await github.keysFor(user);
    } on GithubUnavailable catch (e) {
      throw ApiError(
          503, 'github_unavailable', 'Cannot reach github.com: ${e.message}');
    }
  }

  // --- routes -------------------------------------------------------------------

  Future<Response> _health(Request req) async {
    await store.ping();
    return _json({'ok': true});
  }

  Future<Response> _register(Request req) async {
    if (!_limiter.allow(
        'register:${_clientIp(req)}', limits.registrationsPerIp, _now())) {
      throw ApiError(
          429, 'rate_limited', 'Too many registrations from this address.');
    }
    final body = await _body(req, _maxSmallBody);
    final Attestation att;
    try {
      att = Attestation.fromJson(_jsonBody(body));
    } on EnvshareException catch (e) {
      throw ApiError(400, 'bad_attestation', e.message);
    } on TypeError {
      throw ApiError(
          400, 'bad_attestation', 'Expected {"statement", "ssh_sig"}.');
    }
    final s = att.statement;
    final id = (await s.fingerprint()).id;
    final device = await _authenticate(req, body, registering: s.keys);
    if (device.id != id) {
      throw ApiError(401, 'unauthenticated', 'Signed by a different device.');
    }

    if (checkGithubOnRegister) {
      final keys = await _githubKeys(s.github);
      if (keys == null) {
        throw ApiError(
            422, 'unknown_user', 'GitHub user ${s.github} does not exist.');
      }
      if (keys.isNotEmpty &&
          !await ssh.verify(
            username: s.github,
            keys: keys,
            namespace: AttestationStatement.namespace,
            signature: att.sshSignature,
            message: att.statementText,
          )) {
        throw ApiError(403, 'bad_signature',
            'The attestation is not signed by any SSH key on github.com/${s.github}.keys.');
      }
    }

    final existing = await store.device(id);
    if (existing != null) {
      if (existing.revoked) {
        throw ApiError(
            409, 'revoked', 'Device $id was revoked; create a new one.');
      }
      return _json({'id': id});
    }
    await store.addDevice(DeviceRecord(
      id: id,
      github: s.github,
      ed25519: s.keys.ed25519,
      x25519: s.keys.x25519,
      statement: att.statementText,
      sshSig: att.sshSignature,
      createdAt: _now(),
    ));
    _log('registered device $id for ${s.github}');
    return _json({'id': id}, 201);
  }

  Future<Response> _userDevices(Request req, String github) async {
    final String user;
    try {
      user = normalizeGithubUsername(github);
    } on EnvshareException catch (e) {
      throw ApiError(400, 'bad_request', e.message);
    }
    final devices = await store.activeDevices(user);
    final revocations = await store.revocations(user);
    return _json({
      'devices': [
        for (final d in devices)
          {'id': d.id, 'statement': d.statement, 'ssh_sig': d.sshSig},
      ],
      'revocations': [
        for (final r in revocations)
          {'statement': r.statement, 'signature': r.signature},
      ],
    });
  }

  Future<Response> _revoke(Request req, String id) async {
    final j = _jsonBody(await _body(req, _maxSmallBody));
    final RevocationStatement s;
    final String signature;
    try {
      s = RevocationStatement.parse(j['statement'] as String);
      signature = j['signature'] as String;
    } on EnvshareException catch (e) {
      throw ApiError(400, 'bad_revocation', e.message);
    } on TypeError {
      throw ApiError(
          400, 'bad_revocation', 'Expected {"statement", "signature"}.');
    }
    if (s.deviceId != id) {
      throw ApiError(
          400, 'bad_revocation', 'Statement names a different device.');
    }
    final target = await store.device(id);
    if (target == null || target.github != s.github) {
      throw ApiError(404, 'not_found', '${s.github} has no device $id.');
    }

    switch (s.revokedBy) {
      case DeviceRevocationSigner(:final deviceId):
        final signer = await store.device(deviceId);
        if (signer == null || signer.github != s.github || signer.revoked) {
          throw ApiError(
              403, 'bad_signature', 'Unknown or revoked signing device.');
        }
        try {
          await s.verifyDeviceSignature(
            PublicDeviceKeys(ed25519: signer.ed25519, x25519: signer.x25519),
            signature,
          );
        } on EnvshareException catch (e) {
          throw ApiError(403, 'bad_signature', e.message);
        }
      case SshRevocationSigner():
        final keys = await _githubKeys(s.github) ?? const [];
        if (!await ssh.verify(
          username: s.github,
          keys: keys,
          namespace: RevocationStatement.namespace,
          signature: signature,
          message: s.toText(),
        )) {
          throw ApiError(403, 'bad_signature',
              'Not signed by any SSH key on github.com/${s.github}.keys.');
        }
    }

    await store.revoke(
      RevocationRecord(
        deviceId: id,
        github: s.github,
        signedBy: s.revokedBy.label,
        statement: s.toText(),
        signature: signature,
        createdAt: _now(),
      ),
      _now(),
    );
    _log('revoked device $id of ${s.github}');
    return _json({'revoked': id});
  }

  Future<Response> _upload(Request req) async {
    final body = await _body(req, EnvelopeLimits.maxBytes);
    final sender = await _authenticate(req, body);
    if (!_limiter.allow('send:${sender.id}', limits.sendsPerDevice, _now())) {
      throw ApiError(
          429, 'rate_limited', 'Too many messages from this device.');
    }
    final text = utf8.decode(body, allowMalformed: false);
    final Envelope env;
    try {
      env = Envelope.decode(text);
    } on EnvshareException catch (e) {
      throw ApiError(400, 'bad_envelope', e.message);
    }
    if (env.from.device != sender.id || env.from.github != sender.github) {
      throw ApiError(
          403, 'forbidden', 'from does not match the signing device.');
    }
    try {
      await env.verifySender(
        PublicDeviceKeys(ed25519: sender.ed25519, x25519: sender.x25519),
      );
    } on EnvshareException catch (e) {
      throw ApiError(400, 'bad_envelope', e.message);
    }
    final now = _now();
    if (!env.expires.isAfter(now)) {
      throw ApiError(422, 'expired', 'The envelope has already expired.');
    }
    final problems = <String>[];
    for (final r in env.recipients) {
      final d = await store.device(r.device);
      if (d == null || d.revoked || d.github != r.github) {
        problems.add('${r.github}/${r.device}');
      }
    }
    if (problems.isNotEmpty) {
      throw ApiError(422, 'unknown_recipient',
          'Unknown or revoked recipient device(s): ${problems.join(', ')}');
    }
    // The relay keeps nothing longer than 7 days from receipt, whatever the
    // envelope claims.
    final cap = now.add(EnvelopeLimits.maxTtl);
    final expiresAt = env.expires.isAfter(cap) ? cap : env.expires;
    final added = await store.addMessage(
      MessageRecord(
        id: env.id,
        senderDevice: sender.id,
        senderGithub: sender.github,
        label: env.label,
        envelope: text,
        createdAt: now,
        expiresAt: expiresAt,
      ),
      [for (final r in env.recipients) r.device],
    );
    if (!added) {
      throw ApiError(409, 'duplicate', 'Message ${env.id} already exists.');
    }
    return _json({'id': env.id, 'expires': formatTimestamp(expiresAt)}, 201);
  }

  Future<Response> _inbox(Request req) async {
    final me = await _authenticate(req, const []);
    final messages = await store.inbox(me.id, _now());
    return _json({
      'messages': [
        for (final m in messages)
          {
            'id': m.id,
            'from': {'github': m.senderGithub, 'device': m.senderDevice},
            if (m.label != null) 'label': m.label,
            'size': m.size,
            'created': formatTimestamp(m.createdAt),
            'expires': formatTimestamp(m.expiresAt),
          },
      ],
    });
  }

  Future<Response> _download(Request req, String id) async {
    final me = await _authenticate(req, const []);
    final m = await store.messageFor(id, me.id, _now());
    if (m == null) {
      throw ApiError(404, 'not_found',
          'No message $id for this device (already read, cancelled or expired).');
    }
    return Response.ok(m.envelope,
        headers: {'content-type': 'application/json'});
  }

  Future<Response> _ack(Request req, String id) async {
    final me = await _authenticate(req, const []);
    if (!await store.ack(id, me.id, _now())) {
      throw ApiError(
          404, 'not_found', 'No unread message $id for this device.');
    }
    return Response(204);
  }

  Future<Response> _cancel(Request req, String id) async {
    final me = await _authenticate(req, const []);
    return switch (await store.cancel(id, me.id)) {
      CancelResult.cancelled => Response(204),
      CancelResult.notFound =>
        throw ApiError(404, 'not_found', 'No message $id.'),
      CancelResult.notSender => throw ApiError(
          403, 'forbidden', 'Only the sender can cancel a message.'),
    };
  }
}
