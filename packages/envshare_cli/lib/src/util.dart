import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:path/path.dart' as p;

import 'exit_codes.dart';

final _durationPart = RegExp(r'(\d+)([dhms])');

/// Parses `90s`, `30m`, `4h`, `3d` and combinations such as `1h30m`.
Duration parseDuration(String text) {
  final t = text.trim().toLowerCase();
  if (t.isEmpty || _durationPart.allMatches(t).map((m) => m[0]).join() != t) {
    throw CliException.usage(
      'Cannot read "$text" as a duration.',
      hint: 'Use forms like 30m, 4h, 3d or 1h30m.',
    );
  }
  var total = Duration.zero;
  for (final m in _durationPart.allMatches(t)) {
    final n = int.parse(m[1]!);
    total += switch (m[2]) {
      'd' => Duration(days: n),
      'h' => Duration(hours: n),
      'm' => Duration(minutes: n),
      _ => Duration(seconds: n),
    };
  }
  return total;
}

/// `4h`, `2d 3h`, `12m`: for "expires in" columns.
String formatDuration(Duration d) {
  if (d.isNegative) return 'expired';
  if (d.inDays > 0) {
    final h = d.inHours % 24;
    return h == 0 ? '${d.inDays}d' : '${d.inDays}d ${h}h';
  }
  if (d.inHours > 0) {
    final m = d.inMinutes % 60;
    return m == 0 ? '${d.inHours}h' : '${d.inHours}h ${m}m';
  }
  if (d.inMinutes > 0) return '${d.inMinutes}m';
  return '${d.inSeconds}s';
}

String formatSize(int bytes) =>
    bytes < 1024 ? '$bytes B' : '${(bytes / 1024).toStringAsFixed(1)} KB';

/// Writes [contents] so that no other user can read it at any point: a new
/// file in the same directory is restricted to 0600 before anything is
/// written, then renamed over [path]. On Windows the file inherits the
/// directory's ACL.
Future<void> writePrivateFile(String path, String contents) async {
  final dir = Directory(p.dirname(path));
  await dir.create(recursive: true);
  final tmp = File(p.join(
    dir.path,
    '.${p.basename(path)}.${Random.secure().nextInt(1 << 32).toRadixString(16)}.tmp',
  ));
  await tmp.create(exclusive: true);
  try {
    await restrictPermissions(tmp.path);
    await tmp.writeAsString(contents, encoding: utf8, flush: true);
    await tmp.rename(path);
  } catch (_) {
    if (await tmp.exists()) await tmp.delete();
    rethrow;
  }
}

/// chmod 600 (or 700 for directories) on POSIX systems; a no-op on Windows.
Future<void> restrictPermissions(String path, {bool directory = false}) async {
  if (Platform.isWindows) return;
  final r = await Process.run('chmod', [directory ? '700' : '600', path]);
  if (r.exitCode != 0) {
    throw CliException(
      ExitCode.software,
      'Could not restrict permissions on $path: ${r.stderr}',
    );
  }
}

/// The permission bits of [path] as an octal string such as `600`, or null
/// where that has no meaning (Windows, missing file).
String? permissionBits(String path) {
  if (Platform.isWindows) return null;
  final stat = FileStat.statSync(path);
  if (stat.type == FileSystemEntityType.notFound) return null;
  return (stat.mode & 0x1ff).toRadixString(8);
}
