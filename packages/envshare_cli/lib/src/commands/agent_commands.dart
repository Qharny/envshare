import '../exit_codes.dart';
import '../services/key_agent.dart';
import '../services/resolver.dart';
import '../services/stores.dart';
import '../util.dart';
import 'base.dart';

// ---------------------------------------------------------------------------
// unlock / lock
// ---------------------------------------------------------------------------

class UnlockCommand extends EnvshareCommand {
  UnlockCommand(super.env) {
    argParser.addOption('ttl',
        help: 'How long the key agent runs (max 12h).',
        defaultsTo: '1h',
        valueHelp: 'duration');
  }

  @override
  String get name => 'unlock';
  @override
  String get description =>
      'Unlock your identity for a while, so commands (including ones an AI '
      'agent runs) work without a passphrase. Keys stay in a key agent.';

  @override
  Future<int> run() async {
    restArgs(max: 0);
    requireHuman('envshare unlock',
        why: 'lets commands use your keys without a passphrase');
    if (!KeyAgentProtocol.supported) {
      throw CliException.usage(
          'envshare unlock is not available on Windows yet.');
    }
    final ttl = parseDuration(argResults!['ttl'] as String);
    if (ttl < const Duration(minutes: 1) || ttl > KeyAgentProtocol.maxTtl) {
      throw CliException.usage('--ttl must be between 1m and 12h.');
    }
    final me = identities.load();
    if (!me.needsPassphrase) {
      ui.line(
          'Your identity has no passphrase, so there is nothing to unlock.');
      return ExitCode.ok;
    }
    final keys = await identities.unlockFull(me);
    final running = env.keyAgentLocation.find();
    if (running != null) await KeyAgentClient(running).lock(); // replace it
    final socket = await env.keyAgentLocation.allocate();
    await env.keyAgentLauncher.launch(socket, keys, ttl);
    final until = env.now().add(ttl);
    if (jsonOutput) {
      ui.emitJson({'unlocked': true, 'expires': until.toIso8601String()});
    } else {
      ui.success('Unlocked for ${formatDuration(ttl)} '
          '(until ${until.toLocal().toString().substring(11, 16)}). '
          'Run `envshare lock` to stop sooner.');
      ui.line(ui.dim('  The key agent signs messages and decrypts for this '
          'user only. It never signs trust changes or revocations.'));
    }
    return ExitCode.ok;
  }
}

class LockCommand extends EnvshareCommand {
  LockCommand(super.env);

  @override
  String get name => 'lock';
  @override
  String get description => 'Stop the key agent started by `envshare unlock`.';

  @override
  Future<int> run() async {
    restArgs(max: 0);
    final socket = env.keyAgentLocation.find();
    final stopped = socket != null && await KeyAgentClient(socket).lock();
    if (jsonOutput) {
      ui.emitJson({'locked': true, 'was_running': stopped});
    } else {
      ui.success(stopped ? 'Locked.' : 'No key agent was running.');
    }
    return ExitCode.ok;
  }
}

// ---------------------------------------------------------------------------
// approve
// ---------------------------------------------------------------------------

class ApproveCommand extends EnvshareCommand {
  ApproveCommand(super.env);

  @override
  String get name => 'approve';
  @override
  String get description =>
      'Approve a send that the new-recipient guard stopped, after checking '
      'who it goes to. Without an id, lists pending approvals.';
  @override
  String get invocation => 'envshare approve [id]';

  @override
  Future<int> run() async {
    final args = restArgs(max: 1);
    final pending = PendingApprovals(env);

    if (args.isEmpty) {
      final all = pending.list();
      if (jsonOutput) {
        ui.emitJson({
          'pending': [
            for (final e in all.entries) {'id': e.key, ...e.value},
          ],
        });
      } else if (all.isEmpty) {
        ui.line('Nothing waiting for approval.');
      } else {
        for (final e in all.entries) {
          ui.line('${ui.bold(e.key)}  ${e.value['label']}  →  '
              '${(e.value['users'] as List).join(', ')}  (${e.value['reason']})');
        }
      }
      return ExitCode.ok;
    }

    final id = args.single.toUpperCase();
    requireHuman('envshare approve $id',
        why: 'decides who an agent may send secrets to');
    final request = pending.get(id);
    if (request == null) {
      throw CliException.notFound(
          'No pending approval $id (they expire after an hour).');
    }
    final me = identities.load();
    final res = await resolver(me, relay());
    final users = <ResolvedUser>[];
    ui.line('An agent asked to send ${ui.bold('${request['label']}')} to:');
    for (final name in (request['users'] as List).cast<String>()) {
      final u = await res.resolve(name);
      requireDevices(u);
      users.add(u);
      ui.line('  ${ui.bold(u.github)}');
      for (final d in u.trusted) {
        ui.line(
            '    ${d.name.padRight(16)} ${d.display}  ${trustLabel(d.trust)}'
            '${d.isNew ? ui.yellow('  new since your last exchange') : ''}');
      }
      for (final d in u.unverified) {
        ui.line(
            '    ${d.name.padRight(16)} ${d.display}  ${trustLabel(d.trust)}'
            '  (will not receive it)');
      }
    }
    if (!confirm('Allow sending to exactly these devices?')) {
      ui.line('Not approved.');
      return ExitCode.usage;
    }
    final keys = await identities.unlockFull(me);
    for (final u in users) {
      res.known.pinAll(
        u.github,
        Resolver.pinsFor(u, env.now(), existing: res.known.devicesOf(u.github)),
      );
    }
    await res.known.save(keys);
    await pending.remove(id);
    ui.success('Approved. The agent can now run the send again.');
    return ExitCode.ok;
  }
}
