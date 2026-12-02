import '../crypto/keys.dart';
import '../encoding.dart';
import '../errors.dart';
import 'github.dart';

final _deviceName = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$');

/// Device names: 1-32 characters of letters, digits, `.`, `_` and `-`,
/// starting with a letter or digit.
String validateDeviceName(String name) {
  if (!_deviceName.hasMatch(name)) {
    throw EnvshareFormatException(
      'device name "$name" must be 1-32 letters, digits, ".", "_" or "-"',
    );
  }
  return name;
}

/// The plain-text statement a user signs with their GitHub SSH key at
/// `envshare init`:
///
/// ```text
/// envshare-key-v1
/// github: qharny
/// device: laptop
/// ed25519: <base64>
/// x25519: <base64>
/// created: 2026-12-02T07:10:00Z
/// ```
///
/// Lines are separated by LF and the text ends with one LF. The exact bytes
/// are what `ssh-keygen -Y sign -n envshare-key-v1` signs, so parsing is
/// strict and [parse] only accepts text that [toText] would produce.
final class AttestationStatement {
  AttestationStatement({
    required String github,
    required String device,
    required this.keys,
    required DateTime created,
  })  : github = normalizeGithubUsername(github),
        device = validateDeviceName(device),
        created = truncateToSeconds(created);

  /// SSH signature namespace (`ssh-keygen -n`) and the statement's first line.
  static const namespace = 'envshare-key-v1';

  final String github;
  final String device;
  final PublicDeviceKeys keys;
  final DateTime created;

  String toText() => '$namespace\n'
      'github: $github\n'
      'device: $device\n'
      'ed25519: ${b64(keys.ed25519)}\n'
      'x25519: ${b64(keys.x25519)}\n'
      'created: ${formatTimestamp(created)}\n';

  static AttestationStatement parse(String text) {
    final lines = text.split('\n');
    if (lines.length != 7 || lines.last.isNotEmpty || lines[0] != namespace) {
      throw const EnvshareFormatException(
        'not an envshare-key-v1 statement',
      );
    }
    String value(int i, String label) {
      final prefix = '$label: ';
      if (!lines[i].startsWith(prefix)) {
        throw EnvshareFormatException('statement line ${i + 1} must be $label');
      }
      return lines[i].substring(prefix.length);
    }

    final statement = AttestationStatement(
      github: value(1, 'github'),
      device: value(2, 'device'),
      keys: PublicDeviceKeys(
        ed25519: b64Decode(value(3, 'ed25519'), field: 'ed25519', length: 32),
        x25519: b64Decode(value(4, 'x25519'), field: 'x25519', length: 32),
      ),
      created: parseTimestamp(value(5, 'created'), field: 'created'),
    );
    if (statement.toText() != text) {
      // Catches uppercase usernames and any other non-canonical spelling.
      throw const EnvshareFormatException('statement is not canonical');
    }
    return statement;
  }

  Future<Fingerprint> fingerprint() => keys.fingerprint();
}

/// A statement plus the armored SSH signature over it (the
/// `-----BEGIN SSH SIGNATURE-----` block `ssh-keygen -Y sign` writes). This
/// is what the relay stores in `devices.statement` and `devices.ssh_sig`.
///
/// envshare_core cannot check the SSH signature itself; the CLI runs
/// `ssh-keygen -Y verify` against keys fetched from GitHub. This class does
/// the remaining checks.
final class Attestation {
  Attestation({required this.statementText, required this.sshSignature})
      : statement = AttestationStatement.parse(statementText) {
    if (!sshSignature.trimLeft().startsWith('-----BEGIN SSH SIGNATURE-----')) {
      throw const EnvshareFormatException('ssh_sig is not an SSH signature');
    }
  }

  final String statementText;
  final String sshSignature;
  final AttestationStatement statement;

  /// Checks that the statement names [expectedGithub], and, when
  /// [expectedDeviceId] is given, that its keys hash to that fingerprint.
  /// Run after `ssh-keygen -Y verify` has accepted [sshSignature].
  Future<void> checkClaims({
    required String expectedGithub,
    String? expectedDeviceId,
  }) async {
    final want = normalizeGithubUsername(expectedGithub);
    if (statement.github != want) {
      throw VerificationException(
        'attestation is for ${statement.github}, not $want',
      );
    }
    if (expectedDeviceId != null) {
      final fp = await statement.fingerprint();
      if (fp.id != expectedDeviceId) {
        throw VerificationException(
          'attestation keys do not match device $expectedDeviceId',
        );
      }
    }
  }

  Map<String, Object?> toJson() => {
        'statement': statementText,
        'ssh_sig': sshSignature,
      };

  static Attestation fromJson(Map<String, Object?> json) => Attestation(
        statementText: json.field<String>('statement'),
        sshSignature: json.field<String>('ssh_sig'),
      );
}
