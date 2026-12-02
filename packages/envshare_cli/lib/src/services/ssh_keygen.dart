import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../exit_codes.dart';

/// Wraps the OpenSSH `ssh-keygen -Y` commands. envshare never reads SSH
/// private keys itself: ssh-keygen handles passphrases, ssh-agent and
/// hardware keys.
class SshKeygen {
  SshKeygen({this.executable = 'ssh-keygen', this.sshExecutable = 'ssh'});

  final String executable;
  final String sshExecutable;

  /// Signs [message] with the key at [keyPath] (the private key, or the
  /// public key when the private half is in ssh-agent). ssh-keygen asks for
  /// the key's passphrase on the terminal itself.
  Future<String> sign({
    required String message,
    required String keyPath,
    required String namespace,
  }) async {
    final r = await _run(
      ['-Y', 'sign', '-f', keyPath, '-n', namespace],
      stdinText: message,
    );
    if (r.exitCode != 0 || !r.stdout.contains('BEGIN SSH SIGNATURE')) {
      throw CliException.usage(
        'ssh-keygen could not sign with $keyPath.',
        hint: r.stderr.trim().isEmpty ? null : r.stderr.trim(),
      );
    }
    return r.stdout;
  }

  /// Runs `ssh-keygen -Y verify`. True only if [signature] over [message] was
  /// made by a key in [allowedSigners] for [principal] and [namespace].
  Future<bool> verify({
    required String allowedSigners,
    required String principal,
    required String namespace,
    required String signature,
    required String message,
  }) async {
    if (allowedSigners.trim().isEmpty) return false;
    final dir = await Directory.systemTemp.createTemp('envshare-verify-');
    try {
      final signers = File(p.join(dir.path, 'allowed_signers'));
      final sig = File(p.join(dir.path, 'message.sig'));
      await signers.writeAsString(allowedSigners);
      await sig.writeAsString(signature);
      final r = await _run([
        '-Y',
        'verify',
        '-f',
        signers.path,
        '-I',
        principal,
        '-n',
        namespace,
        '-s',
        sig.path,
      ], stdinText: message);
      return r.exitCode == 0;
    } finally {
      await dir.delete(recursive: true);
    }
  }

  /// `(major, minor)` of the installed OpenSSH, or null if it cannot be found.
  Future<(int, int)?> opensshVersion() async {
    try {
      final r = await Process.run(sshExecutable, ['-V']);
      final m = RegExp(r'OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)')
          .firstMatch('${r.stderr}${r.stdout}');
      if (m == null) return null;
      return (int.parse(m[1]!), int.parse(m[2]!));
    } on ProcessException {
      return null;
    }
  }

  Future<bool> available() async {
    try {
      await Process.run(executable, ['-?']);
      return true;
    } on ProcessException {
      return false;
    }
  }

  Future<_Result> _run(List<String> args, {required String stdinText}) async {
    final Process proc;
    try {
      proc = await Process.start(executable, args);
    } on ProcessException {
      throw CliException.usage(
        'ssh-keygen was not found.',
        hint: 'Install OpenSSH 8.1 or newer and check with `envshare doctor`.',
      );
    }
    final out = proc.stdout.transform(utf8.decoder).join();
    final err = proc.stderr.transform(utf8.decoder).join();
    proc.stdin.write(stdinText);
    await proc.stdin.close();
    return _Result(await proc.exitCode, await out, await err);
  }
}

class _Result {
  _Result(this.exitCode, this.stdout, this.stderr);
  final int exitCode;
  final String stdout;
  final String stderr;
}
