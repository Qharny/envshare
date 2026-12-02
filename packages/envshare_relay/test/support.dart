import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:envshare_relay/envshare_relay.dart';
import 'package:path/path.dart' as p;
import 'package:shelf/shelf.dart';

class FakeGithub implements GithubKeys {
  /// username -> `.keys` body. Missing: the user does not exist.
  final keys = <String, String>{};
  bool down = false;

  @override
  Future<List<SshPublicKey>?> keysFor(String username) async {
    if (down) throw GithubUnavailable('test: github is down');
    final body = keys[normalizeGithubUsername(username)];
    return body == null ? null : parseGithubKeys(body);
  }
}

/// A device with a real SSH-signed attestation.
class TestDevice {
  TestDevice(this.github, this.name, this.keys, this.id, this.attestation);
  final String github;
  final String name;
  final DeviceKeyPair keys;
  final String id;
  final Attestation attestation;

  PublicDeviceKeys get public => keys.publicKeys;
}

class TestEnv {
  TestEnv(this.dir);

  final Directory dir;
  final github = FakeGithub();
  var now = DateTime.utc(2026, 12, 2, 8);
  var _n = 0;

  static Future<TestEnv> create() async =>
      TestEnv(await Directory.systemTemp.createTemp('envshare-relay-test-'));

  Future<void> dispose() => dir.delete(recursive: true);

  /// Creates an SSH key; with [publish] it is added to `github.com/<user>.keys`.
  Future<String> sshKey(String github, {bool publish = true}) async {
    final path = p.join(dir.path, 'key${_n++}');
    final r = await Process.run(
        'ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path]);
    if (r.exitCode != 0) throw StateError('ssh-keygen: ${r.stderr}');
    if (publish) {
      this.github.keys[github] =
          '${this.github.keys[github] ?? ''}${File('$path.pub').readAsStringSync()}';
    } else {
      this.github.keys.putIfAbsent(github, () => '');
    }
    return path;
  }

  Future<String> sshSign(
      String keyPath, String namespace, String message) async {
    final proc = await Process.start(
        'ssh-keygen', ['-Y', 'sign', '-f', keyPath, '-n', namespace]);
    final out = proc.stdout.transform(utf8.decoder).join();
    final err = proc.stderr.transform(utf8.decoder).join();
    proc.stdin.write(message);
    await proc.stdin.close();
    if (await proc.exitCode != 0) throw StateError('sign: ${await err}');
    return out;
  }

  Future<TestDevice> device(String github, String name, String sshKey) async {
    final keys = await DeviceKeyPair.generate();
    final s = AttestationStatement(
        github: github, device: name, keys: keys.publicKeys, created: now);
    final sig =
        await sshSign(sshKey, AttestationStatement.namespace, s.toText());
    return TestDevice(github, name, keys, (await keys.fingerprint()).id,
        Attestation(statementText: s.toText(), sshSignature: sig));
  }

  Relay relay(RelayStore store, {RateLimits limits = RateLimits.unlimited}) =>
      Relay(
        store: store,
        github: github,
        ssh: SshVerifier(),
        limits: limits,
        clock: () => now,
      );
}

class ApiResponse {
  ApiResponse(this.status, this.body);
  final int status;
  final String body;
  Map<String, Object?> get json => jsonDecode(body) as Map<String, Object?>;
  String? get errorCode => (json['error'] as Map?)?['code'] as String?;
  @override
  String toString() => '$status $body';
}

/// Calls the relay's handler in-process, signing as [as] when given.
class Api {
  Api(this.relay, this.env);
  final Relay relay;
  final TestEnv env;
  String? lastAuthorization;

  Future<ApiResponse> call(
    String method,
    String path, {
    Object? json,
    String? raw,
    TestDevice? as,
    String? replayAuthorization,
  }) async {
    final body = raw ?? (json == null ? '' : jsonEncode(json));
    final bytes = utf8.encode(body);
    final headers = <String, String>{'content-type': 'application/json'};
    if (replayAuthorization != null) {
      headers['authorization'] = replayAuthorization;
    } else if (as != null) {
      final auth = await RequestAuth.sign(as.keys,
          method: method, path: path, body: bytes, now: env.now);
      headers['authorization'] = lastAuthorization = auth.toHeader();
    }
    final res = await relay.handler(Request(
      method,
      Uri.parse('http://relay.test$path'),
      body: bytes,
      headers: headers,
    ));
    return ApiResponse(res.statusCode, await res.readAsString());
  }

  Future<ApiResponse> register(TestDevice d) =>
      call('POST', '/v1/devices', json: d.attestation.toJson(), as: d);

  Future<Envelope> seal(TestDevice from, List<TestDevice> to,
          {Duration ttl = const Duration(hours: 4)}) =>
      sealEnvelope(
        sender: from.keys,
        senderGithub: from.github,
        recipients: [
          for (final d in to) RecipientDevice(github: d.github, keys: d.public),
        ],
        payload: Payload.dotenv([('SECRET', 'value')]),
        label: '.env',
        ttl: ttl,
        now: env.now,
      );

  Future<ApiResponse> upload(TestDevice from, Envelope e) =>
      call('POST', '/v1/messages', raw: e.encode(), as: from);
}
