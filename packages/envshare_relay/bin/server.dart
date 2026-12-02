import 'dart:async';
import 'dart:io';

import 'package:envshare_relay/envshare_relay.dart';
import 'package:http/http.dart' as http;
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as io;

Future<void> main() async {
  void log(String msg) =>
      stdout.writeln('${DateTime.now().toUtc().toIso8601String()} $msg');

  final RelayConfig config;
  try {
    config = RelayConfig.fromEnvironment(Platform.environment);
  } on FormatException catch (e) {
    stderr.writeln('envshare-relay: ${e.message}');
    exit(2);
  }

  final RelayStore store;
  if (config.databaseUrl == null) {
    log('WARNING: DATABASE_URL is not set; using in-memory storage. '
        'Everything is lost on restart. Do not run this in production.');
    store = MemoryStore();
  } else {
    store = PostgresStore.connect(config.databaseUrl!);
  }
  await store.migrate();

  final client = http.Client();
  final relay = Relay(
    store: store,
    github: HttpGithubKeys(client),
    ssh: SshVerifier(),
    trustProxy: config.trustProxy,
    checkGithubOnRegister: config.githubCheck,
    log: log,
  );
  final purge = relay.startPurgeJob();

  // Request log: method, path, status and time. Never bodies or headers.
  final handler = const Pipeline()
      .addMiddleware(logRequests(
        // shelf's lines already start with a timestamp.
        logger: (msg, isError) =>
            isError ? stderr.writeln(msg) : stdout.writeln(msg),
      ))
      .addHandler(relay.handler);
  final server = await io.serve(handler, config.host, config.port);
  log('envshare relay listening on ${config.host}:${server.port} '
      '(${config.databaseUrl == null ? 'memory' : 'postgres'}, '
      'github check ${config.githubCheck ? 'on' : 'off'})');

  final done = Completer<void>();
  Future<void> shutdown(ProcessSignal s) async {
    if (done.isCompleted) return;
    log('$s received, shutting down');
    purge.cancel();
    await server.close();
    await store.close();
    client.close();
    done.complete();
  }

  ProcessSignal.sigint.watch().listen(shutdown);
  if (!Platform.isWindows) ProcessSignal.sigterm.watch().listen(shutdown);
  await done.future;
  exit(0);
}
