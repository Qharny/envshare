import 'dart:convert';
import 'dart:io';

import 'package:envshare_core/envshare_core.dart';

import '../exit_codes.dart';
import '../services/stores.dart';
import 'base.dart';

class InitCommand extends EnvshareCommand {
  InitCommand(super.env) {
    argParser
      ..addOption('github', help: 'Your GitHub username.', valueHelp: 'user')
      ..addOption('device-name',
          help: 'A name for this device (default: the host name).',
          valueHelp: 'name')
      ..addOption('ssh-key',
          help: 'The SSH key registered on GitHub to sign with '
              '(default: ~/.ssh/id_ed25519, then id_ecdsa, then id_rsa).',
          valueHelp: 'path')
      ..addFlag('passphrase',
          defaultsTo: true,
          help: 'Protect the device keys with a passphrase. '
              'Use --no-passphrase on CI machines.')
      ..addFlag('force',
          negatable: false,
          help: 'Replace an existing identity on this machine.');
  }

  @override
  String get name => 'init';

  @override
  String get description =>
      'Create device keys, sign them with your GitHub SSH key and register '
      'with the relay.';

  @override
  Future<int> run() async {
    if (identities.exists && argResults!['force'] != true) {
      return _reregister();
    }
    final relayUri = relayUrl; // fail early if no relay is configured

    final github = normalizeGithubUsername(await _githubUser());
    final deviceName = validateDeviceName(
      (argResults!['device-name'] as String?) ?? _defaultDeviceName(),
    );
    final sshKey = _sshKeyPath();
    final githubKeys = await env.github.keysFor(github);
    if (githubKeys.isEmpty) {
      ui.warn('$github has no SSH keys on github.com. Others will see this '
          'device as UNVERIFIED and must confirm its fingerprint in person.');
    }

    final usePassphrase = argResults!['passphrase'] as bool;
    if (usePassphrase && env.agentMode) {
      throw CliException.needsHuman(
        'Choosing a passphrase has to happen in your own terminal.',
        command: 'envshare init',
      );
    }

    final keys = await DeviceKeyPair.generate();
    final statement = AttestationStatement(
      github: github,
      device: deviceName,
      keys: keys.publicKeys,
      created: env.now(),
    );
    ui.line('Signing your envshare keys with $sshKey (ssh-keygen may ask '
        'for its passphrase)…');
    final sig = await env.ssh.sign(
      message: statement.toText(),
      keyPath: sshKey,
      namespace: AttestationStatement.namespace,
    );
    final attestation =
        Attestation(statementText: statement.toText(), sshSignature: sig);

    if (githubKeys.isNotEmpty &&
        !await env.ssh.verify(
          allowedSigners: allowedSignersFile(github, githubKeys),
          principal: github,
          namespace: AttestationStatement.namespace,
          signature: sig,
          message: statement.toText(),
        )) {
      throw CliException.usage(
        '$sshKey is not one of the SSH keys on github.com/$github.keys.',
        hint: 'Pass --ssh-key with a key you have added to GitHub, or add '
            'this key at https://github.com/settings/keys.',
      );
    }

    final passphrase = usePassphrase ? _newPassphrase() : null;
    final keyFile = await KeyFile.seal(
      utf8.encode(jsonEncode(keys.toJson())),
      passphrase: passphrase,
    );
    final identity = StoredIdentity(
      github: github,
      deviceName: deviceName,
      attestation: attestation,
      keyFileText: keyFile,
    );
    await identities.save(identity);
    final fp = await keys.fingerprint();
    ui.success('Created device "$deviceName" for $github');
    ui.line('  fingerprint ${ui.bold(fp.display)}');

    await relay(keys).registerDevice(attestation);
    ui.success('Registered with ${relayUri.host}');
    if (jsonOutput) {
      ui.emitJson({
        'github': github,
        'device': deviceName,
        'device_id': fp.id,
        'fingerprint': fp.display,
        'verified_via_github': githubKeys.isNotEmpty,
        'registered': true,
      });
    }
    return ExitCode.ok;
  }

  /// `init` again on an initialised machine: register the existing device
  /// (useful after a relay change or a failed first registration).
  Future<int> _reregister() async {
    final me = identities.load();
    final keys = await identities.unlock(me);
    await relay(keys).registerDevice(me.attestation);
    final fp = await keys.fingerprint();
    ui.success('Already set up as ${me.github} on device "${me.deviceName}" '
        '(${fp.display}); registration refreshed.');
    ui.detail('Use --force to replace this identity.');
    if (jsonOutput) {
      ui.emitJson({
        'github': me.github,
        'device': me.deviceName,
        'device_id': fp.id,
        'fingerprint': fp.display,
        'registered': true,
      });
    }
    return ExitCode.ok;
  }

  Future<String> _githubUser() async {
    final given = argResults!['github'] as String?;
    if (given != null) return given;
    try {
      final r = await Process.run('git', ['config', '--get', 'github.user']);
      final v = '${r.stdout}'.trim();
      if (r.exitCode == 0 && v.isNotEmpty) return v;
    } on ProcessException {
      // git not installed
    }
    if (env.terminal.interactive) {
      final v = env.terminal.prompt('GitHub username: ')?.trim();
      if (v != null && v.isNotEmpty) return v;
    }
    throw CliException.usage('Which GitHub user are you?',
        hint: 'Pass --github <username>.');
  }

  String _defaultDeviceName() {
    final host = Platform.localHostname
        .split('.')
        .first
        .replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '-')
        .replaceAll(RegExp(r'^[^A-Za-z0-9]+'), '');
    if (host.isEmpty) return 'device';
    return host.length > 32 ? host.substring(0, 32) : host;
  }

  String _sshKeyPath() {
    final given = argResults!['ssh-key'] as String?;
    if (given != null) {
      final path = env.resolve(given);
      if (!File(path).existsSync()) {
        throw CliException.usage('SSH key $path does not exist.');
      }
      return path;
    }
    for (final name in ['id_ed25519', 'id_ecdsa', 'id_rsa']) {
      final path = env.resolve('~/.ssh/$name');
      if (File(path).existsSync()) return path;
    }
    throw CliException.usage(
      'No SSH key found in ~/.ssh.',
      hint: 'Create one with `ssh-keygen -t ed25519`, add it at '
          'https://github.com/settings/keys, then run init again '
          '(or pass --ssh-key).',
    );
  }

  String _newPassphrase() {
    for (var i = 0; i < 3; i++) {
      final a = env.terminal
          .promptSecret('Choose a passphrase for your envshare keys: ');
      if (a == null) break;
      if (a.length < 8) {
        env.err.writeln('Use at least 8 characters.');
        continue;
      }
      final b = env.terminal.promptSecret('Repeat it: ');
      if (a == b) return a;
      env.err.writeln('The passphrases did not match.');
    }
    throw CliException.usage('No passphrase chosen.');
  }
}
