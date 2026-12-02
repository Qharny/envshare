import 'dart:io';

import 'package:envshare_cli/envshare_cli.dart';

Future<void> main(List<String> args) async {
  // `envshare unlock` re-runs this binary as the key agent.
  if (args.isNotEmpty && args.first == keyAgentCommand) {
    exit(await runKeyAgentProcess(args.sublist(1)));
  }
  final env = CliEnvironment.system();
  final code = await runCli(args, env);
  env.httpClient.close();
  await stdout.flush();
  await stderr.flush();
  exit(code);
}
