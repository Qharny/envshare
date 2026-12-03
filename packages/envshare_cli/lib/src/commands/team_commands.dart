import 'package:args/command_runner.dart';
import 'package:envshare_core/envshare_core.dart';

import '../environment.dart';
import '../exit_codes.dart';
import '../services/stores.dart';
import 'base.dart';

/// `envshare team`: named groups of GitHub users for `send --to team:<name>`.
///
/// Teams live only on this device, in a signed `teams.json`. Changing a team
/// changes who receives secrets, so it needs a person at a terminal and the
/// passphrase, like `trust`; reading teams does not.
class TeamCommand extends Command<int> {
  TeamCommand(CliEnvironment env) {
    addSubcommand(_TeamList(env));
    addSubcommand(_TeamAdd(env));
    addSubcommand(_TeamRemove(env));
    addSubcommand(_TeamDelete(env));
  }

  @override
  String get name => 'team';
  @override
  String get description =>
      'Manage named groups of people, for `send --to team:<name>`.';
}

const _why = 'changes who your secrets go to';

abstract class _TeamSubcommand extends EnvshareCommand {
  _TeamSubcommand(super.env);

  Future<(StoredIdentity, Teams)> loadTeams() async {
    final me = identities.load();
    return (me, await Teams.load(env, me));
  }

  Future<void> saveTeams(StoredIdentity me, Teams teams) async =>
      teams.save(await identities.unlockFull(me));

  CliException noTeam(String name) => CliException.notFound(
        'You have no team "$name".',
        hint: 'See your teams with `envshare team list`.',
      );

  List<String> usernames(Iterable<String> args) => {
        for (final a in args)
          for (final u in a.split(','))
            if (u.trim().isNotEmpty) normalizeGithubUsername(u),
      }.toList();
}

class _TeamList extends _TeamSubcommand {
  _TeamList(super.env);

  @override
  String get name => 'list';
  @override
  String get description => 'List your teams, or the members of one.';
  @override
  String get invocation => 'envshare team list [<team>]';

  @override
  Future<int> run() async {
    final rest = restArgs(max: 1);
    final (_, teams) = await loadTeams();
    if (rest.isNotEmpty) {
      final name = Teams.normalizeName(rest.single);
      final members = teams.members(name) ?? (throw noTeam(name));
      if (jsonOutput) {
        ui.emitJson({'team': name, 'members': members});
      } else {
        members.forEach(ui.line);
      }
      return ExitCode.ok;
    }
    if (jsonOutput) {
      ui.emitJson({'teams': teams.all});
      return ExitCode.ok;
    }
    if (teams.isEmpty) {
      ui.line('No teams yet. Create one with '
          '`envshare team add <team> <user>...`.');
      return ExitCode.ok;
    }
    final width =
        teams.all.keys.map((n) => n.length).reduce((a, b) => a > b ? a : b);
    for (final t in teams.all.entries) {
      ui.line('${t.key.padRight(width)}  ${t.value.join(', ')}');
    }
    return ExitCode.ok;
  }
}

class _TeamAdd extends _TeamSubcommand {
  _TeamAdd(super.env);

  @override
  String get name => 'add';
  @override
  String get description =>
      'Add GitHub users to a team, creating it if needed.';
  @override
  String get invocation => 'envshare team add <team> <user>[,<user>]...';

  @override
  Future<int> run() async {
    final rest = restArgs(min: 2);
    final name = Teams.normalizeName(rest.first);
    final users = usernames(rest.skip(1));
    if (users.isEmpty) usageException('Say who to add.');
    requireHuman('envshare team add ${rest.join(' ')}', why: _why);
    final (me, teams) = await loadTeams();
    final current = teams.members(name) ?? const <String>[];

    // Catches names that do not exist on GitHub. A typo that happens to be
    // someone else's username still passes, which is why `team list` and
    // every send show the members. Sends still verify their keys.
    for (final u in users.where((u) => !current.contains(u))) {
      final keys = await env.github.keysFor(u);
      if (keys.isEmpty) {
        ui.warn('$u has no SSH key on GitHub. Sending to them will need '
            '`envshare trust $u --fingerprint …` first.');
      }
    }

    final added = teams.add(name, users);
    for (final u in users.where((u) => !added.contains(u))) {
      ui.warn('$u is already in $name.');
    }
    if (added.isNotEmpty) await saveTeams(me, teams);
    final members = teams.members(name)!;
    if (jsonOutput) {
      ui.emitJson({'team': name, 'added': added, 'members': members});
    } else if (added.isNotEmpty) {
      ui.success('Added ${added.join(', ')} to $name '
          '(${members.length} member${members.length == 1 ? '' : 's'}).');
    }
    return ExitCode.ok;
  }
}

class _TeamRemove extends _TeamSubcommand {
  _TeamRemove(super.env);

  @override
  String get name => 'remove';
  @override
  String get description =>
      'Remove GitHub users from a team. An empty team is deleted.';
  @override
  String get invocation => 'envshare team remove <team> <user>[,<user>]...';

  @override
  Future<int> run() async {
    final rest = restArgs(min: 2);
    final name = Teams.normalizeName(rest.first);
    final users = usernames(rest.skip(1));
    if (users.isEmpty) usageException('Say who to remove.');
    requireHuman('envshare team remove ${rest.join(' ')}', why: _why);
    final (me, teams) = await loadTeams();
    if (teams.members(name) == null) throw noTeam(name);
    final removed = teams.remove(name, users);
    final missing = users.where((u) => !removed.contains(u)).toList();
    if (removed.isEmpty) {
      throw CliException.notFound('${missing.join(', ')} '
          '${missing.length == 1 ? 'is' : 'are'} not in $name.');
    }
    for (final u in missing) {
      ui.warn('$u is not in $name.');
    }
    await saveTeams(me, teams);
    final members = teams.members(name);
    if (jsonOutput) {
      ui.emitJson({
        'team': name,
        'removed': removed,
        'members': members ?? const <String>[],
        'deleted': members == null,
      });
    } else {
      ui.success('Removed ${removed.join(', ')} from $name'
          '${members == null ? '; the team was empty, so it is deleted' : ''}.');
    }
    return ExitCode.ok;
  }
}

class _TeamDelete extends _TeamSubcommand {
  _TeamDelete(super.env);

  @override
  String get name => 'delete';
  @override
  String get description => 'Delete a team. Its members are not affected.';
  @override
  String get invocation => 'envshare team delete <team>';

  @override
  Future<int> run() async {
    final rest = restArgs(min: 1, max: 1);
    final name = Teams.normalizeName(rest.single);
    requireHuman('envshare team delete $name', why: _why);
    final (me, teams) = await loadTeams();
    final members = teams.members(name) ?? (throw noTeam(name));
    if (!confirm('Delete team $name (${members.join(', ')})?')) {
      ui.line('Not deleted.');
      return ExitCode.usage;
    }
    teams.delete(name);
    await saveTeams(me, teams);
    if (jsonOutput) {
      ui.emitJson({'team': name, 'deleted': true});
    } else {
      ui.success('Deleted team $name.');
    }
    return ExitCode.ok;
  }
}
