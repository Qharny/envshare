import '../errors.dart';

final _keyPattern = RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$');

/// Variable names envshare accepts: a letter or underscore, then letters,
/// digits and underscores. These are valid in every shell and OS.
bool isValidDotenvKey(String key) => _keyPattern.hasMatch(key);

enum IssueSeverity { warning, error }

/// Something the sender should look at before sending. Messages never
/// include values.
final class DotenvIssue {
  const DotenvIssue(this.line, this.severity, this.message, {this.key});

  /// 1-based line number where the problem starts.
  final int line;
  final IssueSeverity severity;
  final String message;
  final String? key;

  @override
  String toString() => 'line $line: $message';
}

/// One logical line of a .env file. A quoted value may span several
/// physical lines; [raw] keeps them all, without the final newline.
sealed class DotenvLine {
  const DotenvLine(this.lineNumber, this.raw);
  final int lineNumber;
  final String raw;
}

final class BlankLine extends DotenvLine {
  const BlankLine(super.lineNumber, super.raw);
}

final class CommentLine extends DotenvLine {
  const CommentLine(super.lineNumber, super.raw);
}

final class EntryLine extends DotenvLine {
  const EntryLine(
    super.lineNumber,
    super.raw, {
    required this.key,
    required this.value,
    required this.exported,
  });
  final String key;
  final String value;

  /// The line started with `export `.
  final bool exported;
}

/// A line that could not be parsed. It is kept as-is when merging and never
/// sent.
final class InvalidLine extends DotenvLine {
  const InvalidLine(super.lineNumber, super.raw);
}

/// A parsed .env file that remembers its exact layout, so merging into an
/// existing file keeps comments, order and untouched lines.
///
/// Supported syntax:
///
/// * `NAME=value`, optionally prefixed by `export `, spaces allowed around
///   `=`.
/// * `#` comments on their own line, and after unquoted or quoted values
///   when preceded by whitespace.
/// * Single quotes: literal, may span lines.
/// * Double quotes: `\n`, `\r`, `\t`, `\"`, `\\` and `\$` escapes; may span
///   lines. Other backslashes are kept as written.
/// * No `${VAR}` expansion: values are sent exactly as written, and the
///   recipient's own tooling expands them as before.
final class DotenvDocument {
  DotenvDocument._(this.lines, this.issues);

  final List<DotenvLine> lines;
  final List<DotenvIssue> issues;

  bool get hasErrors => issues.any((i) => i.severity == IssueSeverity.error);

  /// Effective values: for repeated names the last one wins, at the position
  /// where the name first appeared.
  Map<String, String> get values {
    final out = <String, String>{};
    for (final l in lines) {
      if (l is EntryLine) out[l.key] = l.value;
    }
    return out;
  }

  List<(String, String)> get entries =>
      [for (final e in values.entries) (e.key, e.value)];

  static DotenvDocument parse(String text) {
    final physical = text.replaceAll('\r\n', '\n').split('\n');
    if (physical.isNotEmpty && physical.last.isEmpty) physical.removeLast();
    return _Parser(physical).run();
  }

  /// Text of this file after applying [incoming]: changed variables are
  /// rewritten in place (every occurrence), new ones are appended, and
  /// everything else is left byte for byte. Variables missing from
  /// [incoming] are kept.
  String merge(Map<String, String> incoming) {
    final out = StringBuffer();
    final present = <String>{};
    for (final l in lines) {
      if (l is EntryLine && incoming.containsKey(l.key)) {
        present.add(l.key);
        final v = incoming[l.key]!;
        out.writeln(v == l.value
            ? l.raw
            : '${l.exported ? 'export ' : ''}${serializeEntry(l.key, v)}');
      } else {
        out.writeln(l.raw);
      }
    }
    for (final e in incoming.entries) {
      if (!present.contains(e.key)) out.writeln(serializeEntry(e.key, e.value));
    }
    return out.toString();
  }
}

final class _Parser {
  _Parser(this.physical);

  final List<String> physical;
  final lines = <DotenvLine>[];
  final issues = <DotenvIssue>[];
  final _seen = <String, int>{};
  var _i = 0;

  static final _assignment =
      RegExp(r'^\s*(export\s+)?([^=\s]+)\s*=(.*)$', dotAll: true);

  DotenvDocument run() {
    while (_i < physical.length) {
      _parseLine();
    }
    return DotenvDocument._(lines, issues);
  }

  void _issue(int line, String msg, {String? key, bool error = false}) =>
      issues.add(DotenvIssue(
        line,
        error ? IssueSeverity.error : IssueSeverity.warning,
        msg,
        key: key,
      ));

  void _parseLine() {
    final start = _i;
    final lineNo = start + 1;
    final line = physical[_i++];
    final trimmed = line.trim();
    if (trimmed.isEmpty) {
      lines.add(BlankLine(lineNo, line));
      return;
    }
    if (trimmed.startsWith('#')) {
      lines.add(CommentLine(lineNo, line));
      return;
    }
    final m = _assignment.firstMatch(line);
    if (m == null) {
      _issue(lineNo, 'expected NAME=value', error: true);
      lines.add(InvalidLine(lineNo, line));
      return;
    }
    final key = m.group(2)!;
    if (!isValidDotenvKey(key)) {
      _issue(lineNo, 'invalid variable name "$key"', key: key, error: true);
      lines.add(InvalidLine(lineNo, line));
      return;
    }

    final afterEq = m.group(3)!;
    final rest = afterEq.trimLeft();
    final String value;
    if (rest.startsWith('"') || rest.startsWith("'")) {
      final parsed = _quoted(rest, lineNo, key);
      if (parsed == null) {
        _issue(lineNo, 'unterminated quote in $key', key: key, error: true);
        _i = start + 1;
        lines.add(InvalidLine(lineNo, line));
        return;
      }
      value = parsed;
    } else if (rest.startsWith('#') && rest.length != afterEq.length) {
      value = ''; // `NAME= # comment`
    } else {
      final comment = RegExp(r'\s#').firstMatch(rest);
      value = (comment == null ? rest : rest.substring(0, comment.start))
          .trimRight();
    }

    final raw = physical.sublist(start, _i).join('\n');
    lines.add(EntryLine(lineNo, raw,
        key: key, value: value, exported: m.group(1) != null));
    _checkValue(lineNo, key, value);
  }

  /// Parses a quoted value starting at [rest], pulling in following physical
  /// lines while the quote is open. Returns null if it never closes.
  String? _quoted(String rest, int lineNo, String key) {
    final q = rest[0];
    final value = StringBuffer();
    var text = rest.substring(1);
    var pos = 0;
    while (true) {
      if (pos >= text.length) {
        if (_i >= physical.length) return null;
        text = '$text\n${physical[_i++]}';
        continue;
      }
      final ch = text[pos];
      if (ch == q) {
        final trailing = text.substring(pos + 1);
        final t = trailing.trimLeft();
        if (t.isNotEmpty &&
            !(t.startsWith('#') && t.length != trailing.length)) {
          _issue(lineNo, 'text after the closing quote of $key is ignored',
              key: key);
        }
        return value.toString();
      }
      if (q == '"' && ch == r'\' && pos + 1 < text.length) {
        final next = text[pos + 1];
        switch (next) {
          case 'n':
            value.write('\n');
          case 'r':
            value.write('\r');
          case 't':
            value.write('\t');
          case '"' || r'\' || r'$':
            value.write(next);
          default:
            value.write('\\$next');
        }
        pos += 2;
        continue;
      }
      value.write(ch);
      pos++;
    }
  }

  void _checkValue(int lineNo, String key, String value) {
    final earlier = _seen[key];
    if (earlier != null) {
      _issue(lineNo, '$key is also set on line $earlier; the last one is used',
          key: key);
    }
    _seen[key] = lineNo;
    if (value.isEmpty) {
      _issue(lineNo, '$key is empty', key: key);
    } else if (_looksLikePlaceholder(value)) {
      _issue(lineNo, '$key looks like a placeholder', key: key);
    }
  }
}

final _placeholders = {
  'changeme',
  'change_me',
  'change-me',
  'todo',
  'tbd',
  'placeholder',
  'replace_me',
  'replaceme',
};

bool _looksLikePlaceholder(String v) {
  final l = v.toLowerCase();
  return _placeholders.contains(l) ||
      RegExp(r'^x{3,}$').hasMatch(l) ||
      RegExp(r'^<[^<>]+>$').hasMatch(v) ||
      RegExp(r'^your[_-].+[_-]here$').hasMatch(l);
}

final _safeUnquoted = RegExp(r'^[A-Za-z0-9_./:@+,%^~=-]+$');

/// One `NAME=value` line, quoted so that `DotenvDocument.parse` reads back
/// exactly [value]:
///
/// * plain characters only: unquoted;
/// * no `'` and no line break: single quotes, which no common dotenv
///   implementation expands;
/// * otherwise: double quotes with `\\ \" \n \r \$` escapes.
String serializeEntry(String key, String value) {
  if (!isValidDotenvKey(key)) {
    throw EnvshareFormatException('invalid variable name "$key"');
  }
  if (value.isEmpty) return '$key=';
  if (_safeUnquoted.hasMatch(value)) return '$key=$value';
  if (!value.contains("'") && !value.contains('\n') && !value.contains('\r')) {
    return "$key='$value'";
  }
  final escaped = value
      .replaceAll(r'\', r'\\')
      .replaceAll('"', r'\"')
      .replaceAll('\n', r'\n')
      .replaceAll('\r', r'\r')
      .replaceAll(r'$', r'\$');
  return '$key="$escaped"';
}

/// A complete .env file for `pull --overwrite`.
String serializeDotenv(Iterable<(String, String)> entries) {
  final out = StringBuffer();
  for (final (k, v) in entries) {
    out.writeln(serializeEntry(k, v));
  }
  return out.toString();
}
