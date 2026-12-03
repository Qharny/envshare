import 'dart:io';

import 'package:envshare_core/envshare_core.dart';
import 'package:path/path.dart' as p;

import '../exit_codes.dart';
import '../services/relay_client.dart';
import '../services/resolver.dart';
import '../services/stores.dart';
import '../util.dart';
import 'base.dart';

// ---------------------------------------------------------------------------
// send
// ---------------------------------------------------------------------------

class SendCommand extends EnvshareCommand {
  SendCommand(super.env) {
    argParser
      ..addMultiOption('to',
          help: 'GitHub usernames, or team:<name> for a team '
              '(see `envshare team`), comma-separated.',
          valueHelp: 'user,team:name')
      ..addOption('expires',
          help: 'How long the message lives (max 7d). Default 24h or the '
              '`expiry` setting.',
          valueHelp: 'duration')
      ..addOption('label',
          valueHelp: 'text',
          help: 'Label the recipient sees (default: the file name). '
              'The relay can see it too.')
      ..addMultiOption('only',
          help: 'Send only these variables.', valueHelp: 'K1,K2')
      ..addMultiOption('exclude',
          help: 'Send all variables except these.', valueHelp: 'K3')
      ..addFlag('dry-run',
          negatable: false,
          help: 'Show recipients, devices and verification status, then stop.');
  }

  @override
  String get name => 'send';
  @override
  String get description => 'Encrypt a .env file and send it to people.';
  @override
  String get invocation =>
      'envshare send <file> --to <user|team:name>[,...] [options]';

  @override
  Future<int> run() async {
    final file = env.resolve(restArgs(min: 1, max: 1).single);
    final (to, teams) = await _recipients();
    if (to.isEmpty) usageException('Say who to send to with --to <user>.');
    final dryRun = argResults!['dry-run'] as bool;
    final ttl = parseDuration((argResults!['expires'] as String?) ??
        config.read()['expiry'] ??
        '24h');
    if (ttl < EnvelopeLimits.minTtl || ttl > EnvelopeLimits.maxTtl) {
      throw CliException.usage('--expires must be between 1m and 7d.');
    }

    // 1. Read and check the file. Values never appear in messages.
    final f = File(file);
    if (!f.existsSync()) throw CliException.usage('$file does not exist.');
    final doc = DotenvDocument.parse(await f.readAsString());
    for (final issue in doc.issues) {
      final where = '${p.basename(file)}:${issue.line}';
      issue.severity == IssueSeverity.error
          ? ui.danger('$where ${issue.message}')
          : ui.warn('$where ${issue.message}');
    }
    final entries = selectEntries(
      doc.entries,
      only: _set('only'),
      exclude: _set('exclude'),
    );
    if (entries.isEmpty) throw CliException.usage('Nothing to send.');
    if (doc.hasErrors &&
        !dryRun &&
        !confirm('Some lines could not be read and will not be sent. '
            'Send the rest?')) {
      return ExitCode.usage;
    }
    final label = (argResults!['label'] as String?) ?? p.basename(file);

    // 2. Resolve every recipient against GitHub.
    final me = identities.load();
    final client = relay();
    final res = await resolver(me, client);
    final users = <ResolvedUser>[];
    for (final u in to) {
      final r = await res.resolve(u);
      users.add(r);
      _report(r);
    }

    if (dryRun) {
      if (jsonOutput) {
        ui.emitJson({
          'dry_run': true,
          'file': file,
          'label': label,
          'variables': entries.length,
          'expires_in_seconds': ttl.inSeconds,
          if (teams.isNotEmpty) 'teams': teams,
          'recipients': [for (final u in users) u.toJson()],
        });
      }
      return ExitCode.ok;
    }

    // 3. Decide, per user, whether sending is safe.
    final needApproval = <String, String>{}; // user -> why
    for (final u in users) {
      requireDevices(u);
      if (u.trusted.isEmpty) {
        final d = u.unverified.first;
        throw CliException.needsHuman(
          '${u.github} has no SSH key on GitHub, so their device keys '
          'cannot be verified. Compare fingerprints with them by voice or '
          'in person first.',
          command: 'envshare trust ${u.github} --fingerprint ${d.display}',
        );
      }
      if (u.unverified.isNotEmpty) {
        ui.warn('Skipping ${u.unverified.length} unverified device(s) of '
            '${u.github}.');
      }
      final changed = u.trusted.where((d) => d.isNew).toList();
      if (changed.isNotEmpty) {
        for (final d in changed) {
          ui.danger(d.replaces != null
              ? 'The key of ${u.github}\'s device "${d.name}" CHANGED since '
                  'your last exchange (now ${d.display}).'
              : 'New device for ${u.github} since your last exchange: '
                  '"${d.name}" ${d.display}.');
        }
        env.err.writeln('  A new laptop explains this, but so would a '
            'hijacked GitHub account. Check with ${u.github} directly.');
        if (env.agentMode) {
          needApproval[u.github] = 'has new or changed devices';
        } else if (!confirmRisk('Send to ${u.github}\'s new device(s) anyway?',
            rerun: 'envshare send ${argResults!.arguments.join(' ')}')) {
          return ExitCode.usage;
        }
      } else if (env.agentMode && u.firstContact) {
        // New-recipient guard (design doc, "Agent skill"): an agent may only
        // send to people you have already exchanged secrets with.
        needApproval[u.github] = 'has never received secrets from you';
      }
    }
    if (needApproval.isNotEmpty) {
      final id = await PendingApprovals(env).add(
        label: label,
        users: needApproval.keys.toList(),
        reason:
            needApproval.entries.map((e) => '${e.key} ${e.value}').join('; '),
      );
      throw CliException.needsHuman(
        'Not sent: ${needApproval.entries.map((e) => '${e.key} ${e.value}').join('; ')}. '
        'Only you can approve who an agent sends secrets to.',
        command: 'envshare approve $id',
      );
    }

    // 4. Seal, upload, pin.
    final keys = await identities.unlock(me);
    final envelope = await sealEnvelope(
      sender: keys,
      senderGithub: me.github,
      recipients: [
        for (final u in users)
          for (final d in u.trusted)
            RecipientDevice(github: u.github, keys: d.keys),
      ],
      payload: Payload.dotenv(entries),
      label: label,
      ttl: ttl,
      now: env.now(),
    );
    await relay(keys).upload(envelope);
    for (final u in users) {
      res.known.pinAll(
        u.github,
        Resolver.pinsFor(u, env.now(), existing: res.known.devicesOf(u.github)),
      );
    }
    await savePins(res.known, me, keys);

    final expiresIn = formatDuration(envelope.expires.difference(env.now()));
    if (jsonOutput) {
      ui.emitJson({
        'id': envelope.id,
        'label': label,
        'variables': entries.length,
        'expires': formatTimestamp(envelope.expires),
        if (teams.isNotEmpty) 'teams': teams,
        'recipients': [
          for (final u in users)
            {'github': u.github, 'devices': u.trusted.length},
        ],
      });
    } else {
      ui.line('Sent ${entries.length} variable${entries.length == 1 ? '' : 's'}'
          ' · id ${envelope.id} · expires in $expiresIn · burns after read');
    }
    return ExitCode.ok;
  }

  /// The `--to` list with every `team:<name>` replaced by its members
  /// (yourself left out: you already have the file), plus the teams used.
  Future<(List<String>, Map<String, List<String>>)> _recipients() async {
    final to = <String>{};
    final used = <String, List<String>>{};
    StoredIdentity? me;
    Teams? teams;
    for (final arg in argResults!['to'] as List<String>) {
      final a = arg.trim();
      if (a.isEmpty) continue;
      if (!a.toLowerCase().startsWith(Teams.prefix)) {
        to.add(normalizeGithubUsername(a));
        continue;
      }
      final name = Teams.normalizeName(a.substring(Teams.prefix.length));
      me ??= identities.load();
      teams ??= await Teams.load(env, me);
      final members = teams.members(name) ??
          (throw CliException.notFound(
            'You have no team "$name".',
            hint: 'See your teams with `envshare team list`.',
          ));
      final others = members.where((m) => m != me!.github).toList();
      if (others.isEmpty) {
        throw CliException.usage('Team $name has nobody in it but you.');
      }
      used[name] = others;
      to.addAll(others);
    }
    for (final t in used.entries) {
      ui.line(ui.dim('team:${t.key} → ${t.value.join(', ')}'));
    }
    return (to.toList(), used);
  }

  Set<String>? _set(String option) {
    final v = [
      for (final s in argResults![option] as List<String>)
        if (s.trim().isNotEmpty) s.trim(),
    ];
    return v.isEmpty ? null : v.toSet();
  }

  void _report(ResolvedUser u) {
    final trusted = u.trusted;
    final n = trusted.length;
    final how = trusted.any((d) => d.trust == DeviceTrust.github)
        ? 'verified via GitHub SSH key'
        : n > 0
            ? 'fingerprint confirmed'
            : 'UNVERIFIED';
    final line = '${u.github.padRight(8)} $n device${n == 1 ? ' ' : 's'}  $how';
    n > 0 ? ui.success(line) : ui.danger(line);
    for (final e in u.rejected.entries) {
      ui.warn('Ignored device ${e.key} of ${u.github}: ${e.value}');
    }
    for (final id in u.revoked) {
      ui.detail('  revoked device $id');
    }
  }
}

// ---------------------------------------------------------------------------
// inbox
// ---------------------------------------------------------------------------

class InboxCommand extends EnvshareCommand {
  InboxCommand(super.env);

  @override
  String get name => 'inbox';
  @override
  String get description => 'List messages waiting for this device.';

  @override
  Future<int> run() async {
    restArgs(max: 0);
    final me = identities.load();
    final items = await relay(await identities.unlock(me)).inbox();
    if (jsonOutput) {
      ui.emitJson({
        'messages': [
          for (final i in items)
            {
              ...i.toJson(),
              'expires_in_seconds': i.expires.difference(env.now()).inSeconds,
            },
        ],
      });
      return ExitCode.ok;
    }
    if (items.isEmpty) {
      ui.line('No messages waiting.');
      return ExitCode.ok;
    }
    for (final i in items) {
      ui.line('${ui.bold(i.id)}  from ${i.fromGithub}  '
          '${(i.label ?? '').padRight(24)} ${formatSize(i.size).padLeft(7)}  '
          'expires in ${formatDuration(i.expires.difference(env.now()))}');
    }
    return ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// shared receive path for pull and run
// ---------------------------------------------------------------------------

class _Received {
  _Received(this.opened, this.sender, this.senderDevice, this.client, this.seen,
      this.resolver, this.keys, this.me);
  final OpenedEnvelope opened;
  final ResolvedUser sender;
  final ResolvedDevice senderDevice;
  final RelayClient client;
  final SeenMessages seen;
  final Resolver resolver;
  final DeviceKeys keys;
  final StoredIdentity me;

  Envelope get envelope => opened.envelope;

  /// Burn after read: tell the relay to delete it, remember the id, and pin
  /// the sender's devices.
  Future<void> finish(
    DateTime now,
    Future<void> Function(KnownKeys, StoredIdentity, DeviceKeys) savePins,
  ) async {
    await client.ack(envelope.id);
    await seen.add(envelope.id, envelope.expires);
    resolver.known.pinAll(
      sender.github,
      Resolver.pinsFor(sender, now,
          existing: resolver.known.devicesOf(sender.github)),
    );
    await savePins(resolver.known, me, keys);
  }
}

mixin _Receiver on EnvshareCommand {
  Future<_Received> receive(String? requestedId,
      {required String rerun}) async {
    final me = identities.load();
    final keys = await identities.unlock(me);
    final client = relay(keys);

    final String id;
    if (requestedId != null) {
      id = requestedId.toUpperCase();
    } else {
      final items = await client.inbox();
      if (items.isEmpty) throw CliException.notFound('No messages waiting.');
      if (items.length > 1) {
        throw CliException.usage(
          '${items.length} messages are waiting; say which one.',
          hint: items.map((i) => '${i.id} from ${i.fromGithub}').join('\n  '),
        );
      }
      id = items.single.id;
    }

    final envelope = Envelope.decode(await client.download(id));
    // Only a message the relay actually serves again counts as a replay;
    // asking for an already-read id normally ends in "not found" above.
    final seen = SeenMessages(env);
    if (seen.contains(id)) {
      throw CliException.verification(
        'Message $id was already opened on this device; the relay offered '
        'it again (replay).',
      );
    }
    if (envelope.id != id) {
      throw CliException.verification(
          'The relay returned message ${envelope.id} when asked for $id.');
    }

    final res = await resolver(me, client);
    final sender = await res.resolve(envelope.from.github);
    final matches = sender.devices.where((d) => d.id == envelope.from.device);
    if (matches.isEmpty) {
      throw CliException.verification(
        'Message $id claims to come from ${sender.github}\'s device '
        '${envelope.from.device}, which is not a valid, unrevoked device of '
        '${sender.github}.',
        hint: sender.rejected[envelope.from.device],
      );
    }
    final device = matches.single;
    if (device.trust == DeviceTrust.unverified) {
      ui.danger('${sender.github} has no SSH key on GitHub, so this sender '
          'cannot be verified (device ${device.display}).');
      if (!confirmRisk('Open it anyway?',
          rerun:
              'envshare trust ${sender.github} --fingerprint ${device.display}')) {
        throw CliException.usage('Cancelled.');
      }
    } else if (device.isNew) {
      ui.danger(device.replaces != null
          ? 'The key of ${sender.github}\'s device "${device.name}" CHANGED '
              'since your last exchange.'
          : '${sender.github} sent this from a device you have not seen '
              'before: "${device.name}" ${device.display}.');
      if (!confirmRisk('Trust it and open the message?', rerun: rerun)) {
        throw CliException.usage('Cancelled.');
      }
    }

    final opened = await openEnvelope(
      envelope,
      recipient: keys,
      recipientGithub: me.github,
      senderKeys: device.keys,
      now: env.now(),
    );
    return _Received(opened, sender, device, client, seen, res, keys, me);
  }

  String senderLine(_Received r) {
    final trust = switch (r.senderDevice.trust) {
      DeviceTrust.github => 'verified',
      DeviceTrust.fingerprint => 'fingerprint confirmed',
      DeviceTrust.unverified => 'UNVERIFIED',
    };
    final label = r.envelope.label;
    final n = r.opened.payload.entries.length;
    return 'From ${r.sender.github} ($trust)'
        '${label == null ? '' : ' · label $label'} · $n variable${n == 1 ? '' : 's'}';
  }
}

// ---------------------------------------------------------------------------
// pull
// ---------------------------------------------------------------------------

class PullCommand extends EnvshareCommand with _Receiver {
  PullCommand(super.env) {
    argParser
      ..addOption('out', help: 'File to write.', defaultsTo: '.env')
      ..addFlag('merge',
          negatable: false,
          help: 'Update changed variables, add new ones, keep the rest.')
      ..addFlag('overwrite', negatable: false, help: 'Replace the file.')
      ..addFlag('stdout',
          negatable: false,
          help: 'Print the variables instead of writing a file. '
              'Refused in agent mode.')
      ..addFlag('reveal',
          negatable: false,
          help: 'Show values in the diff. Refused in agent mode.');
  }

  @override
  String get name => 'pull';
  @override
  String get description =>
      'Download, verify and decrypt a message, then write or merge it.';
  @override
  String get invocation =>
      'envshare pull [id] [--out .env] [--merge | --overwrite | --stdout]';

  @override
  Future<int> run() async {
    final args = restArgs(max: 1);
    final a = argResults!;
    final modes = ['merge', 'overwrite', 'stdout'].where((m) => a[m] == true);
    if (modes.length > 1) {
      usageException('Choose one of --merge, --overwrite or --stdout.');
    }
    String? mode = modes.isEmpty ? null : modes.single;
    final reveal = a['reveal'] as bool;
    if ((mode == 'stdout' || reveal) && env.agentMode) {
      throw CliException.needsHuman(
        '--${mode == 'stdout' ? 'stdout' : 'reveal'} prints secret values, '
        'which is refused in agent mode so they never reach an AI model.',
        command: 'envshare pull ${a.arguments.join(' ')}',
      );
    }

    final r = await receive(args.isEmpty ? null : args.single,
        rerun: 'envshare pull ${a.arguments.join(' ')}');
    final payload = r.opened.payload;

    if (mode == 'stdout') {
      env.out.write(serializeDotenv(payload.entries));
      await r.finish(env.now(), savePins);
      return ExitCode.ok;
    }

    final out = env.resolve(a['out'] as String);
    final existingFile = File(out);
    final existing = existingFile.existsSync()
        ? DotenvDocument.parse(await existingFile.readAsString())
        : null;
    final changes = diffKeys(existing?.values ?? const {}, payload.entries);

    ui.line(senderLine(r));
    for (final c in changes) {
      if (c.kind == KeyChangeKind.removed && mode != 'overwrite') continue;
      final note = switch (c.kind) {
        KeyChangeKind.added => '(new)',
        KeyChangeKind.changed => '(changed)',
        KeyChangeKind.unchanged => '(same)',
        KeyChangeKind.removed => '(only in your file)',
      };
      final value = reveal ? '  ${payload.asMap[c.key] ?? ''}' : '';
      ui.line('  ${c.symbol} ${c.key.padRight(20)} $note$value');
    }

    if (existing == null) {
      mode ??= 'overwrite';
    } else if (mode == null) {
      if (!env.terminal.interactive) {
        throw CliException.usage(
          '${p.basename(out)} already exists.',
          hint: 'Pass --merge or --overwrite.',
        );
      }
      final answer = env.terminal
          .prompt('Write to ${p.relative(out, from: env.cwd)}? '
              '[merge / overwrite / cancel] ')
          ?.trim()
          .toLowerCase();
      mode = switch (answer) {
        'merge' || 'm' => 'merge',
        'overwrite' || 'o' => 'overwrite',
        _ => null,
      };
      if (mode == null) {
        ui.line('Cancelled. The message is still on the relay.');
        return ExitCode.ok;
      }
    }

    final text = mode == 'merge'
        ? existing!.merge(payload.asMap)
        : serializeDotenv(payload.entries);
    await writePrivateFile(out, text);
    await r.finish(env.now(), savePins);
    final ignored = await _ensureGitignored(out);

    final shown = p.relative(out, from: env.cwd);
    if (jsonOutput) {
      ui.emitJson({
        'id': r.envelope.id,
        'from': {
          'github': r.sender.github,
          'device': r.senderDevice.id,
          'trust': r.senderDevice.trust.name,
        },
        if (r.envelope.label != null) 'label': r.envelope.label,
        'variables': payload.entries.length,
        'changes': [
          for (final c in changes)
            if (c.kind != KeyChangeKind.removed || mode == 'overwrite')
              {'key': c.key, 'change': c.kind.name},
        ],
        'written': out,
        'mode': mode,
        'gitignored': ignored,
      });
    } else {
      ui.success('Wrote ./$shown (mode 600) · message deleted from relay');
    }
    return ExitCode.ok;
  }

  /// Returns whether [file] is ignored by git afterwards, or null when it is
  /// not inside a git repository.
  Future<bool?> _ensureGitignored(String file) async {
    final dir = p.dirname(file);
    ProcessResult r;
    try {
      r = await Process.run('git', ['check-ignore', '-q', file],
          workingDirectory: dir);
    } on ProcessException {
      return null;
    }
    if (r.exitCode == 0) return true;
    if (r.exitCode != 1) return null; // 128: not a git repository
    final name = p.basename(file);
    final add = env.agentMode
        ? false
        : flag('yes') ||
            (env.terminal.interactive &&
                (env.terminal
                            .prompt(
                                '$name is not in .gitignore. Add it? [Y/n] ')
                            ?.trim()
                            .toLowerCase() ??
                        'n') !=
                    'n');
    if (!add) {
      ui.warn('$name is not ignored by git. Add it to .gitignore so it is '
          'never committed.');
      return false;
    }
    final gi = File(p.join(dir, '.gitignore'));
    final current = gi.existsSync() ? await gi.readAsString() : '';
    final sep = current.isEmpty || current.endsWith('\n') ? '' : '\n';
    await gi.writeAsString('$current$sep$name\n');
    ui.success('Added $name to .gitignore');
    return true;
  }
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

class RunCommand extends EnvshareCommand with _Receiver {
  RunCommand(super.env);

  @override
  String get name => 'run';
  @override
  String get description =>
      'Decrypt a message into memory and start a command with its variables. '
      'Nothing is written to disk. The message burns, like pull.';
  @override
  String get invocation => 'envshare run [id] -- <command> [args]';

  @override
  Future<int> run() async {
    final raw = argResults!.arguments;
    final dash = raw.indexOf('--');
    if (dash < 0 || dash == raw.length - 1) {
      usageException(
          'Put the command after --, e.g. envshare run -- npm start');
    }
    final before = raw.sublist(0, dash);
    if (before.length > 1) usageException('Expected at most one message id.');
    final command = raw.sublist(dash + 1);

    final r = await receive(before.isEmpty ? null : before.single,
        rerun: 'envshare run ${raw.join(' ')}');
    ui.line(senderLine(r));
    await r.finish(env.now(), savePins);

    final Process proc;
    try {
      proc = await Process.start(
        command.first,
        command.sublist(1),
        environment: r.opened.payload.asMap,
        workingDirectory: env.cwd,
        mode: ProcessStartMode.inheritStdio,
        runInShell: env.isWindows,
      );
    } on ProcessException catch (e) {
      throw CliException.usage(
          'Could not start ${command.first}: ${e.message}');
    }
    return proc.exitCode;
  }
}

// ---------------------------------------------------------------------------
// cancel
// ---------------------------------------------------------------------------

class CancelCommand extends EnvshareCommand {
  CancelCommand(super.env);

  @override
  String get name => 'cancel';
  @override
  String get description => 'Withdraw a message nobody has read yet.';
  @override
  String get invocation => 'envshare cancel <id>';

  @override
  Future<int> run() async {
    final id = restArgs(min: 1, max: 1).single;
    final me = identities.load();
    await relay(await identities.unlock(me)).cancel(id);
    if (jsonOutput) {
      ui.emitJson({'id': id.toUpperCase(), 'cancelled': true});
    } else {
      ui.success('Cancelled ${id.toUpperCase()}');
    }
    return ExitCode.ok;
  }
}
