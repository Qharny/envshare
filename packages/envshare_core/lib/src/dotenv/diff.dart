import '../errors.dart';

enum KeyChangeKind { added, changed, unchanged, removed }

/// One line of the key-name diff `envshare pull` shows. Holds no values.
final class KeyChange {
  const KeyChange(this.key, this.kind);
  final String key;
  final KeyChangeKind kind;

  /// `+`, `~`, `=` or `-`, as in the design doc's example session.
  String get symbol => switch (kind) {
        KeyChangeKind.added => '+',
        KeyChangeKind.changed => '~',
        KeyChangeKind.unchanged => '=',
        KeyChangeKind.removed => '-',
      };

  @override
  String toString() => '$symbol $key';
}

/// Compares [incoming] with what is in the existing file. Incoming keys come
/// first in their own order, then keys only the existing file has
/// (`removed`, which matters for `--overwrite` only).
List<KeyChange> diffKeys(
  Map<String, String> existing,
  Iterable<(String, String)> incoming,
) {
  final out = <KeyChange>[];
  final seen = <String>{};
  for (final (k, v) in incoming) {
    seen.add(k);
    final old = existing[k];
    out.add(KeyChange(
      k,
      old == null
          ? KeyChangeKind.added
          : old == v
              ? KeyChangeKind.unchanged
              : KeyChangeKind.changed,
    ));
  }
  for (final k in existing.keys) {
    if (!seen.contains(k)) out.add(KeyChange(k, KeyChangeKind.removed));
  }
  return out;
}

/// Applies `send --only` and `--exclude`. A name in either list that is not
/// in the file is an error: a typo in `--exclude` would otherwise send the
/// secret the user meant to hold back.
List<(String, String)> selectEntries(
  List<(String, String)> entries, {
  Set<String>? only,
  Set<String>? exclude,
}) {
  final names = {for (final (k, _) in entries) k};
  for (final (flag, set) in [('--only', only), ('--exclude', exclude)]) {
    final unknown = set?.where((k) => !names.contains(k)).toList() ?? [];
    if (unknown.isNotEmpty) {
      throw EnvshareFormatException(
        '$flag names variables not in the file: ${unknown.join(', ')}',
      );
    }
  }
  return [
    for (final (k, v) in entries)
      if ((only == null || only.contains(k)) &&
          (exclude == null || !exclude.contains(k)))
        (k, v),
  ];
}
