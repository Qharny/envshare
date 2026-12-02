import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:http/http.dart' as http;

import '../exit_codes.dart';

/// Where a user's SSH public keys come from. Always GitHub itself, never the
/// relay: this is what stops a malicious relay from swapping keys.
abstract class GithubKeySource {
  /// The user's SSH public keys. Empty if they have none. Throws a
  /// [CliException] with [ExitCode.notFound] if the user does not exist.
  Future<List<SshPublicKey>> keysFor(String username);
}

class HttpGithubKeys implements GithubKeySource {
  HttpGithubKeys(this._client);

  final http.Client _client;
  final _cache = <String, List<SshPublicKey>>{};

  @override
  Future<List<SshPublicKey>> keysFor(String username) async {
    final user = normalizeGithubUsername(username);
    final cached = _cache[user];
    if (cached != null) return cached;
    final http.Response res;
    try {
      res = await _client
          .get(githubKeysUrl(user))
          .timeout(const Duration(seconds: 20));
    } on SocketException catch (e) {
      throw CliException.network('Could not reach github.com: ${e.message}');
    } on http.ClientException catch (e) {
      throw CliException.network('Could not reach github.com: ${e.message}');
    } on Exception catch (e) {
      throw CliException.network('Could not reach github.com: $e');
    }
    if (res.statusCode == 404) {
      throw CliException.notFound('GitHub user "$user" does not exist.');
    }
    if (res.statusCode != 200) {
      throw CliException.network(
        'github.com answered ${res.statusCode} for $user\'s keys.',
      );
    }
    return _cache[user] = parseGithubKeys(res.body);
  }
}
