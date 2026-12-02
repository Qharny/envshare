import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;

/// A user's SSH public keys from github.com. The relay checks attestations
/// against them only to keep junk out; clients never rely on that check and
/// verify against GitHub themselves.
abstract class GithubKeys {
  /// The user's keys, empty if they have none, or null if the user does not
  /// exist. Throws [GithubUnavailable] if GitHub cannot be reached.
  Future<List<SshPublicKey>?> keysFor(String username);
}

class GithubUnavailable implements Exception {
  GithubUnavailable(this.message);
  final String message;
}

/// Fetches `https://github.com/<user>.keys`, caching answers for a few
/// minutes so a burst of registrations does not hammer GitHub.
class HttpGithubKeys implements GithubKeys {
  HttpGithubKeys(this._client, {this.ttl = const Duration(minutes: 5)});

  final http.Client _client;
  final Duration ttl;
  final _cache = <String, (DateTime, List<SshPublicKey>?)>{};

  @override
  Future<List<SshPublicKey>?> keysFor(String username) async {
    final user = normalizeGithubUsername(username);
    final hit = _cache[user];
    if (hit != null && DateTime.now().difference(hit.$1) < ttl) return hit.$2;
    final http.Response res;
    try {
      res = await _client
          .get(githubKeysUrl(user))
          .timeout(const Duration(seconds: 15));
    } on Exception catch (e) {
      throw GithubUnavailable('$e');
    }
    final List<SshPublicKey>? keys;
    if (res.statusCode == 404) {
      keys = null;
    } else if (res.statusCode == 200) {
      keys = parseGithubKeys(res.body);
    } else {
      throw GithubUnavailable('github.com answered ${res.statusCode}');
    }
    _cache[user] = (DateTime.now(), keys);
    return keys;
  }
}

/// `ssh-keygen -Y verify`. The relay image ships OpenSSH for this.
class SshVerifier {
  SshVerifier({this.executable = 'ssh-keygen'});

  final String executable;

  Future<bool> verify({
    required String username,
    required List<SshPublicKey> keys,
    required String namespace,
    required String signature,
    required String message,
  }) async {
    if (keys.isEmpty) return false;
    final dir = await Directory.systemTemp.createTemp('envshare-relay-');
    try {
      final signers = File(p.join(dir.path, 'allowed_signers'));
      final sig = File(p.join(dir.path, 'message.sig'));
      await signers.writeAsString(
          allowedSignersFile(username, keys, namespace: namespace));
      await sig.writeAsString(signature);
      final proc = await Process.start(executable, [
        '-Y',
        'verify',
        '-f',
        signers.path,
        '-I',
        normalizeGithubUsername(username),
        '-n',
        namespace,
        '-s',
        sig.path,
      ]);
      final drain = Future.wait([
        proc.stdout.drain<void>(),
        proc.stderr.transform(utf8.decoder).join(),
      ]);
      proc.stdin.write(message);
      await proc.stdin.close();
      await drain;
      return await proc.exitCode == 0;
    } finally {
      await dir.delete(recursive: true);
    }
  }
}
