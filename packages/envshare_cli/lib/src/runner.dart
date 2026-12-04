import 'package:args/command_runner.dart';
import 'package:envshare_core/envshare_core.dart';

import 'commands/agent_commands.dart';
import 'commands/identity_commands.dart';
import 'commands/init.dart';
import 'commands/messaging.dart';
import 'commands/team_commands.dart';
import 'environment.dart';
import 'exit_codes.dart';
import 'ui.dart';

const cliVersion = '0.2.0';

class EnvshareRunner extends CommandRunner<int> {
  EnvshareRunner(CliEnvironment env)
      : super(
          'envshare',
          'Send .env files end-to-end encrypted to GitHub users.',
        ) {
    argParser
      ..addOption('relay',
          help: 'Relay URL (overrides config).', valueHelp: 'url')
      ..addFlag('json', negatable: false, help: 'Machine-readable output.')
      ..addFlag('yes',
          abbr: 'y', negatable: false, help: 'Answer yes to prompts.')
      ..addFlag('verbose',
          abbr: 'v', negatable: false, help: 'More detail on stderr.')
      ..addFlag('version', negatable: false, help: 'Print the version.');
    for (final c in [
      InitCommand(env),
      WhoamiCommand(env),
      SendCommand(env),
      InboxCommand(env),
      PullCommand(env),
      RunCommand(env),
      CancelCommand(env),
      KeysCommand(env),
      TrustCommand(env),
      TeamCommand(env),
      ApproveCommand(env),
      UnlockCommand(env),
      LockCommand(env),
      DeviceCommand(env),
      DoctorCommand(env),
      ConfigCommand(env),
    ]) {
      addCommand(c);
    }
  }
}

/// Runs the CLI and returns the process exit code. Never throws.
Future<int> runCli(List<String> args, CliEnvironment env) async {
  final runner = EnvshareRunner(env);
  final json = args.contains('--json');
  final ui = Ui(env, json: json, verbose: args.contains('--verbose'));

  int fail(int code, String message, [String? hint]) {
    if (json) {
      ui.emitJson({
        'error': {
          'exit_code': code,
          'message': message,
          if (hint != null) 'hint': hint,
        },
      });
    }
    ui.danger(message);
    if (hint != null) env.err.writeln('  $hint');
    return code;
  }

  try {
    final parsed = runner.parse(args);
    if (parsed['version'] == true) {
      env.out.writeln('envshare $cliVersion');
      return ExitCode.ok;
    }
    return await runner.runCommand(parsed) ?? ExitCode.ok;
  } on UsageException catch (e) {
    if (!json) env.err.writeln('${e.message}\n\n${e.usage}');
    return json ? fail(ExitCode.usage, e.message) : ExitCode.usage;
  } on CliException catch (e) {
    return fail(e.exitCode, e.message, e.hint);
  } on EnvshareException catch (e) {
    final c = CliException.fromCore(e);
    return fail(c.exitCode, c.message);
  }
}
