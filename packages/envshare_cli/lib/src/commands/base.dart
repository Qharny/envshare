import 'package:args/command_runner.dart';
import 'package:envshare_core/envshare_core.dart';

import '../environment.dart';
import '../exit_codes.dart';
import '../services/relay_client.dart';
import '../services/resolver.dart';
import '../services/stores.dart';
import '../ui.dart';

abstract class EnvshareCommand extends Command<int> {
  EnvshareCommand(this.env);

  final CliEnvironment env;

  late final Ui ui = Ui(env, json: flag('json'), verbose: flag('verbose'));

  bool flag(String name) => (globalResults?[name] as bool?) ?? false;

  bool get jsonOutput => flag('json');

  late final IdentityStore identities = IdentityStore(env);
  late final ConfigStore config = ConfigStore(env);

  /// `--relay`, else `ENVSHARE_RELAY`, else `config.json`.
  Uri get relayUrl {
    final value = (globalResults?['relay'] as String?) ??
        env.vars['ENVSHARE_RELAY'] ??
        config.read()['relay'];
    if (value == null || value.isEmpty) {
      throw CliException.usage(
        'No relay is configured.',
        hint: 'Run `envshare config set relay <url>` or pass --relay <url>.',
      );
    }
    final uri = Uri.tryParse(value);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      throw CliException.usage('"$value" is not a valid relay URL.');
    }
    return uri;
  }

  RelayClient relay([DeviceKeys? keys]) =>
      RelayClient(relayUrl, env.httpClient, keys: keys, clock: env.now);

  Future<Resolver> resolver(StoredIdentity me, RelayClient relay) async =>
      Resolver(
        relay: relay,
        github: env.github,
        ssh: env.ssh,
        known: await KnownKeys.load(env, me),
      );

  /// Saves trust pins if they changed. Pins are signed with the device's
  /// own key, which the key agent refuses to do on purpose, so with only the
  /// agent available a person at a terminal is asked for the passphrase, and
  /// in agent mode the pins stay as they were (the new-recipient guard has
  /// already stopped any send that would need new ones).
  Future<void> savePins(
    KnownKeys known,
    StoredIdentity me,
    DeviceKeys keys,
  ) async {
    if (!known.dirty) return;
    if (keys is DeviceKeyPair) return known.save(keys);
    if (env.agentMode) {
      ui.detail('Trust pins not updated: only the key agent is available.');
      return;
    }
    ui.line('Remembering these keys needs your passphrase once.');
    await known.save(await identities.unlockFull(me));
  }

  /// Stops unless a person is at a terminal. For `trust`, `approve`,
  /// `unlock`, `device revoke` and anything else an agent must never do
  /// itself. [why] completes "… so only you can run it".
  void requireHuman(String command, {String why = 'changes who you trust'}) {
    if (env.agentMode) {
      throw CliException.needsHuman(
        '`$command` $why, so only you can run it.',
        command: command,
      );
    }
  }

  /// A confirmation that protects against impersonation (new or changed
  /// keys, unverified people). `--yes` does not count in agent mode.
  bool confirmRisk(String question, {required String rerun}) {
    if (env.agentMode) {
      throw CliException.needsHuman(question, command: rerun);
    }
    if (flag('yes')) return true;
    return _ask(question);
  }

  /// An ordinary confirmation. `--yes` answers it.
  bool confirm(String question) {
    if (flag('yes')) return true;
    if (!env.terminal.interactive) {
      throw CliException.usage('$question Pass --yes to confirm.');
    }
    return _ask(question);
  }

  bool _ask(String question) {
    final a = env.terminal.prompt('$question [y/N] ')?.trim().toLowerCase();
    return a == 'y' || a == 'yes';
  }

  /// Rest arguments, with a usage error if the count is wrong.
  List<String> restArgs({int min = 0, int? max}) {
    final rest = argResults!.rest;
    if (rest.length < min || (max != null && rest.length > max)) {
      usageException(
        min == max && min == 1
            ? 'Expected exactly one argument.'
            : 'Wrong number of arguments.',
      );
    }
    return rest;
  }

  String trustLabel(DeviceTrust t) => switch (t) {
        DeviceTrust.github => ui.green('verified via GitHub SSH key'),
        DeviceTrust.fingerprint => ui.green('fingerprint confirmed'),
        DeviceTrust.unverified => ui.red('UNVERIFIED'),
      };
}
