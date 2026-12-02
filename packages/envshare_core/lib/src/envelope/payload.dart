import 'dart:convert';
import 'dart:typed_data';

import '../dotenv/parser.dart' show isValidDotenvKey;
import '../encoding.dart';
import '../errors.dart';

/// The plaintext inside an envelope, before padding:
///
/// ```json
/// {"entries":[["APP_NAME","pocket-spend"],["DATABASE_URL","postgres://…"]],"kind":"dotenv"}
/// ```
///
/// Variables travel as parsed key/value pairs, not raw file text, so the
/// recipient can diff, merge or `run` without guessing at formatting. `kind`
/// leaves room for other file types later (an open question for v1).
final class Payload {
  Payload.dotenv(Iterable<(String, String)> entries)
      : kind = dotenvKind,
        entries = List.unmodifiable(entries) {
    final seen = <String>{};
    for (final (k, v) in this.entries) {
      if (!isValidDotenvKey(k)) {
        throw EnvshareFormatException('invalid variable name "$k"');
      }
      if (!seen.add(k)) {
        throw EnvshareFormatException('duplicate variable "$k"');
      }
      if (v.contains('\u0000')) {
        throw EnvshareFormatException('variable "$k" contains a NUL byte');
      }
    }
  }

  static const dotenvKind = 'dotenv';

  final String kind;
  final List<(String, String)> entries;

  Map<String, String> get asMap => {for (final (k, v) in entries) k: v};

  Uint8List encode() => utf8Bytes(canonicalJson({
        'kind': kind,
        'entries': [
          for (final (k, v) in entries) [k, v],
        ],
      }));

  static Payload decode(List<int> bytes) {
    final String text;
    try {
      text = utf8.decode(bytes);
    } on FormatException {
      throw const EnvshareFormatException('payload is not UTF-8');
    }
    final json = decodeJsonObject(text, what: 'payload');
    json.onlyFields({'kind', 'entries'}, what: 'payload');
    final kind = json.field<String>('kind', context: 'payload');
    if (kind != dotenvKind) {
      throw EnvshareFormatException('unsupported payload kind "$kind"');
    }
    final raw = json.field<List<Object?>>('entries', context: 'payload');
    final entries = <(String, String)>[];
    for (final e in raw) {
      if (e is! List<Object?> ||
          e.length != 2 ||
          e[0] is! String ||
          e[1] is! String) {
        throw const EnvshareFormatException(
          'payload entries must be [name, value] string pairs',
        );
      }
      entries.add((e[0] as String, e[1] as String));
    }
    return Payload.dotenv(entries);
  }
}
