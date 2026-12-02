import 'dart:io';

import 'package:args/command_runner.dart';
import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;

import '../environment.dart';
import '../exit_codes.dart';
import '../runner.dart' show cliVersion;
import '../services/key_agent.dart';
import '../services/resolver.dart';
import '../services/stores.dart';
import '../util.dart';
import 'base.dart';

// ---------------------------------------------------------------------------
// whoami
// ---------------------------------------------------------------------------

class WhoamiCommand extends EnvshareCommand {
  WhoamiCommand(super.env);

  @override
  String get name => 'whoami';
  @override
  String get description =>
      'Show your GitHub username, device, fingerprint and verification status.';

  @override
  Future<int> run() async {
    restArgs(max: 0);
    final me = identities.load();
    final fp = await me.publicKeys.fingerprint();
    String status;
    try {
      final self = await (await resolver(me, relay())).resolve(me.github);
      final mine = self.devices.where((d) => d.id == fp.id);
      status = mine.isNotEmpty
          ? mine.single.trust.name
          : self.revoked.contains(fp.id)
              ? 'revoked'
              : self.rejected.containsKey(fp.id)
                  ? 'rejected'
                  : 'not_registered';
    } on CliException catch (e) {
      if (e.exitCode != ExitCode.network) rethrow;
      ui.warn(e.message);
      status = 'unknown';
    }
    if (jsonOutput) {
      ui.emitJson({
        'github': me.github,
        'device': me.deviceName,
        'device_id': fp.id,
        'fingerprint': fp.display,
        'status': status,
        'passphrase': me.needsPassphrase,
      });
      return ExitCode.ok;
    }
    ui.line('${ui.bold(me.github)} · device "${me.deviceName}"');
    ui.line('  fingerprint ${fp.display}');
    ui.line('  status      ${switch (status) {
      'github' => ui.green('verified via GitHub SSH key'),
      'fingerprint' || 'unverified' => ui.yellow(
          'unverified (no SSH key on GitHub; others must confirm your fingerprint)'),
      'revoked' => ui.red('revoked'),
      'rejected' =>
        ui.red('attestation no longer matches your GitHub SSH keys'),
      'not_registered' =>
        ui.yellow('not registered with the relay (run envshare init)'),
      _ => 'unknown (relay or GitHub unreachable)',
    }}');
    return ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------

class KeysCommand extends EnvshareCommand {
  KeysCommand(super.env);

  @override
  String get name => 'keys';
  @override
  String get description =>
      'List the variable names in a .env file. Never prints values.';
  @override
  String get invocation => 'envshare keys <file>';

  @override
  Future<int> run() async {
    final file = env.resolve(restArgs(min: 1, max: 1).single);
    final f = File(file);
    if (!f.existsSync()) throw CliException.usage('$file does not exist.');
    final doc = DotenvDocument.parse(await f.readAsString());
    final names = doc.values.keys.toList();
    if (jsonOutput) {
      ui.emitJson({
        'file': file,
        'keys': names,
        'issues': [
          for (final i in doc.issues)
            {
              'line': i.line,
              'severity': i.severity.name,
              'message': i.message,
            },
        ],
      });
      return ExitCode.ok;
    }
    for (final n in names) {
      ui.line(n);
    }
    for (final i in doc.issues) {
      ui.warn('${p.basename(file)}:${i.line} ${i.message}');
    }
    return ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// trust
// ---------------------------------------------------------------------------

class TrustCommand extends EnvshareCommand {
  TrustCommand(super.env) {
    argParser.addOption('fingerprint',
        help: 'Confirm this device after comparing its fingerprint with the '
            'person by voice or in person.',
        valueHelp: '4F2A-91C3-…');
  }

  @override
  String get name => 'trust';
  @override
  String get description =>
      'Confirm an unverified person\'s device, or accept a key change.';
  @override
  String get invocation => 'envshare trust <user> [--fingerprint <fp>]';

  @override
  Future<int> run() async {
    final user = normalizeGithubUsername(restArgs(min: 1, max: 1).single);
    requireHuman('envshare trust $user');
    final me = identities.load();
    final res = await resolver(me, relay());
    final resolved = await res.resolve(user);
    requireDevices(resolved);
    final fpText = argResults!['fingerprint'] as String?;
    // Pins are signed with the device key itself; the key agent refuses that.
    final keys = await identities.unlockFull(me);

    if (fpText != null) {
      final fp = Fingerprint.parse(fpText);
      final match = resolved.devices.where((d) => d.id == fp.id);
      if (match.isEmpty) {
        throw CliException.verification(
          'None of $user\'s devices has fingerprint ${fp.display}.',
          hint:
              'Their devices: ${resolved.devices.map((d) => d.display).join(', ')}. '
              'If they read you a different one, do not trust any of them.',
        );
      }
      final d = match.single;
      res.known.pin(
        user,
        d.id,
        PinnedDevice(
          name: d.name,
          keys: d.keys,
          source: d.trust == DeviceTrust.github
              ? PinSource.github
              : PinSource.fingerprint,
          pinned: env.now(),
        ),
      );
      await res.known.save(keys);
      ui.success('Trusted $user\'s device "${d.name}" (${d.display})');
      return ExitCode.ok;
    }

    if (resolved.trusted.isEmpty) {
      throw CliException.usage(
        '$user has no SSH key on GitHub, so pass the fingerprint they read '
        'to you.',
        hint: 'envshare trust $user --fingerprint <fingerprint>',
      );
    }
    ui.line('$user\'s devices, verified against their GitHub SSH keys:');
    for (final d in resolved.trusted) {
      ui.line('  ${d.name.padRight(16)} ${d.display}'
          '${d.isNew ? ui.yellow('  (new)') : ''}');
    }
    if (!confirm('Pin exactly these devices for $user?')) return ExitCode.usage;
    res.known.pinAll(user, Resolver.pinsFor(resolved, env.now()));
    await res.known.save(keys);
    ui.success('Pinned ${resolved.trusted.length} device(s) for $user');
    return ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// device list | revoke
// ---------------------------------------------------------------------------

class DeviceCommand extends Command<int> {
  DeviceCommand(CliEnvironment env) {
    addSubcommand(_DeviceList(env));
    addSubcommand(_DeviceRevoke(env));
  }

  @override
  String get name => 'device';
  @override
  String get description => 'Manage your own devices.';
}

class _DeviceList extends EnvshareCommand {
  _DeviceList(super.env);

  @override
  String get name => 'list';
  @override
  String get description => 'List your devices.';

  @override
  Future<int> run() async {
    final me = identities.load();
    final myId = await me.deviceId();
    final self = await (await resolver(me, relay())).resolve(me.github);
    if (jsonOutput) {
      ui.emitJson({...self.toJson(), 'this_device': myId});
      return ExitCode.ok;
    }
    for (final d in self.devices) {
      ui.line('${d.id == myId ? '*' : ' '} ${d.name.padRight(16)} '
          '${d.display}  ${trustLabel(d.trust)}');
    }
    for (final id in self.revoked) {
      ui.line(ui.dim('  revoked          ${Fingerprint.parse(id).display}'));
    }
    return ExitCode.ok;
  }
}

class _DeviceRevoke extends EnvshareCommand {
  _DeviceRevoke(super.env) {
    argParser.addOption('ssh-key',
        help: 'Sign the revocation with your GitHub SSH key instead of this '
            'device (for when this device is the one being revoked, or lost).',
        valueHelp: 'path');
  }

  @override
  String get name => 'revoke';
  @override
  String get description => 'Revoke one of your devices, e.g. a lost laptop.';
  @override
  String get invocation => 'envshare device revoke <name-or-fingerprint>';

  @override
  Future<int> run() async {
    final target = restArgs(min: 1, max: 1).single;
    requireHuman('envshare device revoke $target',
        why: 'cuts a device off for good');
    final me = identities.load();
    final myId = await me.deviceId();
    final self = await (await resolver(me, relay())).resolve(me.github);
    final byName = self.devices.where((d) => d.name == target).toList();
    List<ResolvedDevice> matches = byName;
    if (matches.isEmpty) {
      try {
        final fp = Fingerprint.parse(target);
        matches = self.devices.where((d) => d.id == fp.id).toList();
      } on EnvshareException {
        matches = const [];
      }
    }
    if (matches.isEmpty) {
      throw CliException.notFound('You have no active device "$target".');
    }
    if (matches.length > 1) {
      throw CliException.usage(
        'Several devices are called "$target"; use the fingerprint.',
        hint: matches.map((d) => d.display).join(', '),
      );
    }
    final d = matches.single;
    if (d.id == myId) {
      ui.warn('This is the device you are using. After revoking it, envshare '
          'stops working here until you run `envshare init --force`.');
    }
    if (!confirm('Revoke "${d.name}" (${d.display})? People will stop '
        'sending to it immediately.')) {
      return ExitCode.usage;
    }

    final sshKey = argResults!['ssh-key'] as String?;
    final RevocationStatement statement;
    final String signature;
    if (sshKey != null) {
      statement = RevocationStatement(
        github: me.github,
        deviceId: d.id,
        revokedBy: const SshRevocationSigner(),
        created: env.now(),
      );
      signature = await env.ssh.sign(
        message: statement.toText(),
        keyPath: env.resolve(sshKey),
        namespace: RevocationStatement.namespace,
      );
    } else {
      statement = RevocationStatement(
        github: me.github,
        deviceId: d.id,
        revokedBy: DeviceRevocationSigner(myId),
        created: env.now(),
      );
      // The key agent refuses to sign revocations, so this needs the keys.
      signature =
          await statement.signWithDevice(await identities.unlockFull(me));
    }
    await relay().revoke(statement, signature);
    ui.success('Revoked "${d.name}" (${d.display})');
    return ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

class DoctorCommand extends EnvshareCommand {
  DoctorCommand(super.env);

  @override
  String get name => 'doctor';
  @override
  String get description =>
      'Check OpenSSH, your GitHub keys, the relay and file permissions.';

  @override
  Future<int> run() async {
    final checks = <Map<String, Object?>>[];
    void add(String name, String status, String detail) =>
        checks.add({'check': name, 'status': status, 'detail': detail});

    add('cli_version', 'ok', 'envshare $cliVersion');
    add('agent_mode', 'ok', env.agentMode ? 'on' : 'off');

    final v = await env.ssh.opensshVersion();
    if (v == null) {
      add('openssh', 'fail',
          'ssh / ssh-keygen not found; install OpenSSH 8.1+');
    } else {
      final (major, minor) = v;
      final ok = major > 8 || (major == 8 && minor >= 1);
      add('openssh', ok ? 'ok' : 'fail',
          'OpenSSH $major.$minor${ok ? '' : ' is too old for ssh-keygen -Y; need 8.1+'}');
    }

    StoredIdentity? me;
    if (!identities.exists) {
      add('identity', 'fail', 'no identity; run envshare init');
    } else {
      try {
        me = identities.load();
        final fp = await me.publicKeys.fingerprint();
        add(
            'identity',
            'ok',
            '${me.github} · ${me.deviceName} · ${fp.display}'
                '${me.needsPassphrase ? '' : ' · no passphrase'}');
        if (me.needsPassphrase) {
          final socket = env.keyAgentLocation.find();
          final agent = socket == null
              ? null
              : await KeyAgentClient(socket).keysFor(me.publicKeys);
          add(
            'key_agent',
            agent == null ? 'warn' : 'ok',
            agent == null
                ? 'locked; agents need you to run envshare unlock first'
                : 'unlocked until ${agent.expires.toIso8601String()}',
          );
        }
        final bits = permissionBits(identities.path);
        if (bits != null) {
          add(
              'identity_permissions',
              bits == '600' ? 'ok' : 'fail',
              bits == '600'
                  ? 'identity.json is mode 600'
                  : 'identity.json is mode $bits; run chmod 600 ${identities.path}');
        }
      } on CliException catch (e) {
        add('identity', 'fail', e.message);
      }
    }

    if (me != null) {
      try {
        final keys = await env.github.keysFor(me.github);
        add(
            'github_keys',
            keys.isEmpty ? 'warn' : 'ok',
            keys.isEmpty
                ? 'no SSH keys on github.com/${me.github}.keys; others will see you as unverified'
                : '${keys.length} SSH key(s) on github.com/${me.github}.keys');
      } on CliException catch (e) {
        add('github_keys', 'fail', e.message);
      }
    }

    Uri? relayUri;
    try {
      relayUri = relayUrl;
    } on CliException catch (e) {
      add('relay', 'fail', e.message);
    }
    if (relayUri != null) {
      try {
        if (me == null) {
          await relay().userDevices('envshare');
          add('relay', 'ok', 'reachable at $relayUri');
        } else {
          final self = await (await resolver(me, relay())).resolve(me.github);
          final myId = await me.deviceId();
          final mine = self.devices.where((d) => d.id == myId);
          add('relay', 'ok', 'reachable at $relayUri');
          add(
            'registration',
            mine.isNotEmpty ? 'ok' : 'fail',
            mine.isNotEmpty
                ? 'this device is registered (${mine.single.trust.name})'
                : self.revoked.contains(myId)
                    ? 'this device was revoked'
                    : 'this device is not registered; run envshare init',
          );
        }
      } on CliException catch (e) {
        add('relay', 'fail', e.message);
      }
    }

    final failed = checks.any((c) => c['status'] == 'fail');
    if (jsonOutput) {
      ui.emitJson({'ok': !failed, 'version': cliVersion, 'checks': checks});
    } else {
      for (final c in checks) {
        final mark = switch (c['status']) {
          'ok' => ui.green('✓'),
          'warn' => ui.yellow('!'),
          _ => ui.red('✗'),
        };
        ui.line('$mark ${'${c['check']}'.padRight(21)} ${c['detail']}');
      }
    }
    return failed ? ExitCode.usage : ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

class ConfigCommand extends Command<int> {
  ConfigCommand(CliEnvironment env) {
    addSubcommand(_ConfigSet(env));
    addSubcommand(_ConfigGet(env));
  }

  @override
  String get name => 'config';
  @override
  String get description => 'Read or change settings (relay, expiry).';
}

class _ConfigSet extends EnvshareCommand {
  _ConfigSet(super.env);

  @override
  String get name => 'set';
  @override
  String get description =>
      'Change a setting: relay <url> or expiry <duration>.';
  @override
  String get invocation => 'envshare config set <key> <value>';

  @override
  Future<int> run() async {
    final a = restArgs(min: 2, max: 2);
    await config.set(a[0], a[1]);
    ui.success('${a[0]} = ${a[1]}');
    return ExitCode.ok;
  }
}

class _ConfigGet extends EnvshareCommand {
  _ConfigGet(super.env);

  @override
  String get name => 'get';
  @override
  String get description => 'Show settings.';

  @override
  Future<int> run() async {
    final a = restArgs(max: 1);
    final c = config.read();
    if (jsonOutput) {
      ui.emitJson(a.isEmpty ? c : {a.single: c[a.single]});
    } else if (a.isEmpty) {
      for (final e in c.entries) {
        ui.line('${e.key} = ${e.value}');
      }
    } else {
      ui.line(c[a.single] ?? '');
    }
    return ExitCode.ok;
  }
}
