// Holds the lock Teams.save takes, as another envshare process would:
//   dart run test/fixtures/hold_teams_lock.dart <teams.json>
// Prints "locked", waits for a line on stdin, then rewrites teams.json and
// releases the lock.
import 'dart:convert';
import 'dart:io';

Future<void> main(List<String> args) async {
  final teams = args.single;
  final raf = await File('$teams.lock').open(mode: FileMode.append);
  await raf.lock(FileLock.exclusive);
  stdout.writeln('locked');
  await stdout.flush();
  await stdin.transform(utf8.decoder).transform(const LineSplitter()).first;
  File(teams).writeAsStringSync('{"changed": "by another process"}');
  await raf.unlock();
  await raf.close();
}
