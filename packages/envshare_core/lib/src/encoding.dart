import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'errors.dart';

/// Standard base64 (RFC 4648 section 4) with padding.
String b64(List<int> bytes) => base64.encode(bytes);

/// Decodes standard, padded base64 and rejects any other spelling of the same
/// bytes (URL-safe alphabet, missing padding, non-zero trailing bits).
///
/// If [length] is given, the decoded value must be exactly that long.
Uint8List b64Decode(String value, {required String field, int? length}) {
  final Uint8List bytes;
  try {
    bytes = base64.decode(value);
  } on FormatException {
    throw EnvshareFormatException('$field is not valid base64');
  }
  if (base64.encode(bytes) != value) {
    throw EnvshareFormatException('$field is not canonical base64');
  }
  if (length != null && bytes.length != length) {
    throw EnvshareFormatException(
      '$field must be $length bytes, got ${bytes.length}',
    );
  }
  return bytes;
}

const _hexDigits = '0123456789abcdef';

/// Lowercase hex.
String hex(List<int> bytes) {
  final out = StringBuffer();
  for (final b in bytes) {
    out
      ..write(_hexDigits[b >> 4])
      ..write(_hexDigits[b & 0x0f]);
  }
  return out.toString();
}

Uint8List hexDecode(String value) {
  if (value.length.isOdd || !RegExp(r'^[0-9a-fA-F]*$').hasMatch(value)) {
    throw const EnvshareFormatException('invalid hex');
  }
  final out = Uint8List(value.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));

Uint8List concatBytes(List<List<int>> parts) {
  final b = BytesBuilder(copy: false);
  for (final p in parts) {
    b.add(p);
  }
  return b.toBytes();
}

/// Constant-time comparison for secrets and MACs.
bool bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

final Random _secure = Random.secure();

Uint8List randomBytes(int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = _secure.nextInt(256);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

/// Serialises [value] as canonical JSON, the subset of RFC 8785 (JCS) that
/// envshare uses: objects with keys sorted by UTF-16 code units, no
/// whitespace, strings escaped minimally, integers only (no floats).
///
/// Allowed values: `String`, `int`, `bool`, `null`, `List`, and `Map` with
/// `String` keys.
String canonicalJson(Object? value) {
  final out = StringBuffer();
  _writeCanonical(out, value);
  return out.toString();
}

void _writeCanonical(StringBuffer out, Object? value) {
  switch (value) {
    case null:
      out.write('null');
    case bool b:
      out.write(b ? 'true' : 'false');
    case int i:
      // JCS uses IEEE 754 doubles; stay inside the exactly representable range.
      if (i.abs() > 9007199254740991) {
        throw ArgumentError.value(i, 'value', 'integer out of safe range');
      }
      out.write(i);
    case double _:
      throw ArgumentError.value(value, 'value', 'floats are not allowed');
    case String s:
      _writeString(out, s);
    case List<Object?> l:
      out.write('[');
      for (var i = 0; i < l.length; i++) {
        if (i > 0) out.write(',');
        _writeCanonical(out, l[i]);
      }
      out.write(']');
    case Map<String, Object?> m:
      final keys = m.keys.toList()..sort();
      out.write('{');
      for (var i = 0; i < keys.length; i++) {
        if (i > 0) out.write(',');
        _writeString(out, keys[i]);
        out.write(':');
        _writeCanonical(out, m[keys[i]]);
      }
      out.write('}');
    default:
      throw ArgumentError.value(value, 'value', 'not a JSON value');
  }
}

void _writeString(StringBuffer out, String s) {
  out.write('"');
  for (final unit in s.codeUnits) {
    switch (unit) {
      case 0x22:
        out.write(r'\"');
      case 0x5c:
        out.write(r'\\');
      case 0x08:
        out.write(r'\b');
      case 0x0c:
        out.write(r'\f');
      case 0x0a:
        out.write(r'\n');
      case 0x0d:
        out.write(r'\r');
      case 0x09:
        out.write(r'\t');
      default:
        if (unit < 0x20) {
          out.write(r'\u');
          out.write(unit.toRadixString(16).padLeft(4, '0'));
        } else {
          out.writeCharCode(unit);
        }
    }
  }
  out.write('"');
}

/// Parses JSON and requires the top level to be an object.
Map<String, Object?> decodeJsonObject(String text, {required String what}) {
  final Object? decoded;
  try {
    decoded = jsonDecode(text);
  } on FormatException catch (e) {
    throw EnvshareFormatException('$what is not valid JSON: ${e.message}');
  }
  if (decoded is! Map<String, Object?>) {
    throw EnvshareFormatException('$what must be a JSON object');
  }
  return decoded;
}

/// Typed field access for decoded JSON objects, with protocol errors instead
/// of type errors.
extension JsonFields on Map<String, Object?> {
  T field<T>(String name, {String? context}) {
    final v = this[name];
    if (v is! T) {
      final where = context == null ? name : '$context.$name';
      throw EnvshareFormatException(
        v == null && !containsKey(name)
            ? 'missing field $where'
            : 'field $where has the wrong type',
      );
    }
    return v;
  }

  /// Rejects fields outside [allowed], so that a signed object cannot carry
  /// data that verifiers silently ignore.
  void onlyFields(Set<String> allowed, {required String what}) {
    final extra = keys.where((k) => !allowed.contains(k)).toList();
    if (extra.isNotEmpty) {
      throw EnvshareFormatException('$what has unknown field(s): $extra');
    }
  }
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// RFC 3339 in UTC with second precision, e.g. `2026-12-02T07:10:00Z`.
String formatTimestamp(DateTime t) {
  final u = t.toUtc();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${u.year.toString().padLeft(4, '0')}-${two(u.month)}-${two(u.day)}'
      'T${two(u.hour)}:${two(u.minute)}:${two(u.second)}Z';
}

final _timestampPattern =
    RegExp(r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$');

DateTime parseTimestamp(String value, {required String field}) {
  final m = _timestampPattern.firstMatch(value);
  if (m == null) {
    throw EnvshareFormatException(
      '$field must look like 2026-12-02T07:10:00Z',
    );
  }
  final parts = [for (var i = 1; i <= 6; i++) int.parse(m.group(i)!)];
  final t = DateTime.utc(
    parts[0],
    parts[1],
    parts[2],
    parts[3],
    parts[4],
    parts[5],
  );
  // DateTime.utc normalises out-of-range values (month 13 becomes January);
  // reject those instead.
  if (formatTimestamp(t) != value) {
    throw EnvshareFormatException('$field is not a valid date and time');
  }
  return t;
}

/// Drops sub-second precision so that times survive a format/parse round
/// trip unchanged.
DateTime truncateToSeconds(DateTime t) {
  final u = t.toUtc();
  return DateTime.utc(u.year, u.month, u.day, u.hour, u.minute, u.second);
}

// ---------------------------------------------------------------------------
// ULID
// ---------------------------------------------------------------------------

const _crockford = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
final _ulidPattern = RegExp(r'^[0-7][0-9A-HJKMNP-TV-Z]{25}$');

/// A ULID: 48-bit millisecond timestamp plus 80 random bits, in Crockford
/// base32 (26 characters). Message IDs sort by creation time.
String newUlid(DateTime now, {List<int>? randomness}) {
  final r = randomness ?? randomBytes(10);
  if (r.length != 10) throw ArgumentError('ULID randomness must be 10 bytes');
  final ms = now.toUtc().millisecondsSinceEpoch;
  final bytes = Uint8List(16);
  for (var i = 0; i < 6; i++) {
    bytes[i] = (ms >> (8 * (5 - i))) & 0xff;
  }
  bytes.setRange(6, 16, r);
  // 128 bits -> 26 base32 characters, the first holding the top 3 bits.
  var acc = BigInt.zero;
  for (final b in bytes) {
    acc = (acc << 8) | BigInt.from(b);
  }
  final out = List.filled(26, '0');
  for (var i = 25; i >= 0; i--) {
    out[i] = _crockford[(acc & BigInt.from(31)).toInt()];
    acc >>= 5;
  }
  return out.join();
}

bool isUlid(String s) => _ulidPattern.hasMatch(s);
