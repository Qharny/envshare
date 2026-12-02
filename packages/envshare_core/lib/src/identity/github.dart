import '../errors.dart';
import 'attestation.dart';

/// GitHub usernames: 1-39 characters, letters, digits and single hyphens, not
/// starting or ending with a hyphen. GitHub treats them case-insensitively,
/// so envshare stores and compares them in lowercase.
final _username = RegExp(r'^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$');

/// Lowercases and validates a GitHub username.
String normalizeGithubUsername(String input) {
  final u = input.trim().toLowerCase();
  if (!_username.hasMatch(u)) {
    throw EnvshareFormatException('"$input" is not a valid GitHub username');
  }
  return u;
}

bool isNormalizedGithubUsername(String s) => _username.hasMatch(s);

/// The `https://github.com/<user>.keys` URL to fetch directly from GitHub,
/// never through the relay.
Uri githubKeysUrl(String username) =>
    Uri.https('github.com', '/${normalizeGithubUsername(username)}.keys');

const _sshKeyTypes = {
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com',
};

final _b64Body = RegExp(r'^[A-Za-z0-9+/]+={0,2}$');

/// A public key line from GitHub's `.keys` endpoint.
final class SshPublicKey {
  const SshPublicKey(this.type, this.base64Body);

  final String type;
  final String base64Body;

  @override
  String toString() => '$type $base64Body';
}

/// Parses the body of `https://github.com/<user>.keys`.
///
/// Lines that are not a known key type with a plain base64 body are skipped,
/// so nothing from the response can inject options or extra principals into
/// the allowed-signers file.
List<SshPublicKey> parseGithubKeys(String body) {
  final keys = <SshPublicKey>[];
  for (final line in body.split('\n')) {
    final parts = line.trim().split(RegExp(r'\s+'));
    if (parts.length < 2) continue;
    if (!_sshKeyTypes.contains(parts[0])) continue;
    if (!_b64Body.hasMatch(parts[1])) continue;
    keys.add(SshPublicKey(parts[0], parts[1]));
  }
  return keys;
}

/// Contents of an allowed-signers file (see `ssh-keygen(1)`, ALLOWED SIGNERS)
/// that lets `ssh-keygen -Y verify -I <username> -n <namespace>` accept
/// signatures from any of [keys] for [namespace] only.
String allowedSignersFile(
  String username,
  List<SshPublicKey> keys, {
  String namespace = AttestationStatement.namespace,
}) {
  final principal = normalizeGithubUsername(username);
  final out = StringBuffer();
  for (final k in keys) {
    out.writeln('$principal namespaces="$namespace" ${k.type} ${k.base64Body}');
  }
  return out.toString();
}
