import 'dart:convert';
import 'dart:typed_data';

import '../crypto/keys.dart';
import '../crypto/primitives.dart';
import '../encoding.dart';
import '../errors.dart';
import '../identity/github.dart';

/// Protocol limits (design doc, "Limits and operations").
abstract final class EnvelopeLimits {
  static const maxBytes = 64 * 1024;
  static const defaultTtl = Duration(hours: 24);
  static const minTtl = Duration(minutes: 1);
  static const maxTtl = Duration(days: 7);

  /// How far in the future `created` may be, to allow for clock drift.
  static const maxClockSkew = Duration(minutes: 5);
  static const maxLabelLength = 200;
}

/// `from` in an envelope.
final class EnvelopeSender {
  EnvelopeSender({required String github, required this.device})
      : github = normalizeGithubUsername(github) {
    if (!Fingerprint.isId(device)) {
      throw const EnvshareFormatException('from.device must be a device id');
    }
  }

  final String github;

  /// Fingerprint id of the sending device.
  final String device;

  Map<String, Object?> toJson() => {'github': github, 'device': device};
}

/// One entry of `recipients`: the content key sealed for one device.
final class RecipientEntry {
  RecipientEntry({
    required String github,
    required this.device,
    required List<int> nonce,
    required List<int> wrappedKey,
  })  : github = normalizeGithubUsername(github),
        nonce = Uint8List.fromList(nonce),
        wrappedKey = Uint8List.fromList(wrappedKey) {
    if (!Fingerprint.isId(device)) {
      throw const EnvshareFormatException('recipient device must be an id');
    }
    if (this.nonce.length != xNonceLength ||
        this.wrappedKey.length != keyLength + tagLength) {
      throw const EnvshareFormatException('recipient entry has bad lengths');
    }
  }

  final String github;
  final String device;
  final Uint8List nonce;

  /// The 32-byte content key sealed with XChaCha20-Poly1305 (48 bytes).
  final Uint8List wrappedKey;

  Map<String, Object?> toJson() => {
        'github': github,
        'device': device,
        'nonce': b64(nonce),
        'wrapped_key': b64(wrappedKey),
      };
}

/// An envelope (v1) as stored by the relay. See docs/PROTOCOL.md.
///
/// Construction checks shape only. Use `openEnvelope` to verify and decrypt.
final class Envelope {
  Envelope({
    required this.id,
    required this.from,
    required DateTime created,
    required DateTime expires,
    required this.label,
    required List<int> epk,
    required List<RecipientEntry> recipients,
    required List<int> nonce,
    required List<int> ciphertext,
    required List<int> sig,
  })  : created = truncateToSeconds(created),
        expires = truncateToSeconds(expires),
        epk = Uint8List.fromList(epk),
        recipients = List.unmodifiable(recipients),
        nonce = Uint8List.fromList(nonce),
        ciphertext = Uint8List.fromList(ciphertext),
        sig = Uint8List.fromList(sig) {
    if (!isUlid(id)) {
      throw const EnvshareFormatException('id must be a ULID');
    }
    checkLabel(label);
    final ttl = this.expires.difference(this.created);
    if (ttl < EnvelopeLimits.minTtl || ttl > EnvelopeLimits.maxTtl) {
      throw const EnvshareFormatException(
        'expires must be between 1 minute and 7 days after created',
      );
    }
    if (this.epk.length != keyLength ||
        this.nonce.length != xNonceLength ||
        this.sig.length != signatureLength ||
        this.ciphertext.length < tagLength) {
      throw const EnvshareFormatException('envelope field has a bad length');
    }
    if (this.recipients.isEmpty) {
      throw const EnvshareFormatException('envelope has no recipients');
    }
    final devices = <String>{};
    for (final r in this.recipients) {
      if (!devices.add(r.device)) {
        throw EnvshareFormatException('device ${r.device} is listed twice');
      }
    }
  }

  static const version = 1;

  final String id;
  final EnvelopeSender from;
  final DateTime created;
  final DateTime expires;
  final String? label;
  final Uint8List epk;
  final List<RecipientEntry> recipients;
  final Uint8List nonce;
  final Uint8List ciphertext;
  final Uint8List sig;

  static void checkLabel(String? label) {
    if (label == null) return;
    if (label.isEmpty ||
        label.length > EnvelopeLimits.maxLabelLength ||
        label.codeUnits.any((u) => u < 0x20 || u == 0x7f)) {
      throw const EnvshareFormatException(
        'label must be 1-200 characters with no control characters',
      );
    }
  }

  /// Every field except `ciphertext` and `sig`. Its hash is the associated
  /// data of the payload encryption.
  static Map<String, Object?> headerJson({
    required String id,
    required EnvelopeSender from,
    required DateTime created,
    required DateTime expires,
    required String? label,
    required List<int> epk,
    required List<RecipientEntry> recipients,
    required List<int> nonce,
  }) =>
      {
        'v': version,
        'id': id,
        'from': from.toJson(),
        'created': formatTimestamp(created),
        'expires': formatTimestamp(expires),
        if (label != null) 'label': label,
        'epk': b64(epk),
        'recipients': [for (final r in recipients) r.toJson()],
        'nonce': b64(nonce),
      };

  Map<String, Object?> get header => headerJson(
        id: id,
        from: from,
        created: created,
        expires: expires,
        label: label,
        epk: epk,
        recipients: recipients,
        nonce: nonce,
      );

  /// SHA-256 of the canonical header: the payload's associated data.
  static Future<Uint8List> headerHash(Map<String, Object?> header) =>
      sha256(utf8Bytes(canonicalJson(header)));

  /// The bytes the sender's Ed25519 key signs, after the context prefix:
  /// the canonical JSON of every field except `sig`.
  static Uint8List signedBytes(
    Map<String, Object?> header,
    List<int> ciphertext,
  ) =>
      utf8Bytes(canonicalJson({...header, 'ciphertext': b64(ciphertext)}));

  Map<String, Object?> toJson() => {
        ...header,
        'ciphertext': b64(ciphertext),
        'sig': b64(sig),
      };

  /// Canonical JSON. Deterministic, so identical envelopes are identical
  /// bytes.
  String encode() => canonicalJson(toJson());

  /// Checks the signature against [senderKeys], which the caller must have
  /// verified for `from.github` via GitHub. Also confirms that the keys are
  /// the device named in `from.device`.
  Future<void> verifySender(PublicDeviceKeys senderKeys) async {
    final fp = await senderKeys.fingerprint();
    if (fp.id != from.device) {
      throw VerificationException(
        'sender keys are device ${fp.id}, envelope says ${from.device}',
      );
    }
    final ok = await verifyWithContext(
      senderKeys.ed25519,
      SigningContext.envelope,
      signedBytes(header, ciphertext),
      sig,
    );
    if (!ok) {
      throw const VerificationException('envelope signature is invalid');
    }
  }

  /// Parses an envelope strictly: unknown fields, wrong types,
  /// non-canonical base64 and oversize input are all rejected.
  static Envelope decode(String text) {
    if (utf8.encode(text).length > EnvelopeLimits.maxBytes) {
      throw const LimitException('envelope is larger than 64 KB');
    }
    final j = decodeJsonObject(text, what: 'envelope');
    j.onlyFields({
      'v',
      'id',
      'from',
      'created',
      'expires',
      'label',
      'epk',
      'recipients',
      'nonce',
      'ciphertext',
      'sig',
    }, what: 'envelope');
    final v = j.field<int>('v');
    if (v != version) {
      throw EnvshareFormatException('unsupported envelope version $v');
    }

    final fromJson = j.field<Map<String, Object?>>('from');
    fromJson.onlyFields({'github', 'device'}, what: 'from');

    final recipients = <RecipientEntry>[];
    for (final r in j.field<List<Object?>>('recipients')) {
      if (r is! Map<String, Object?>) {
        throw const EnvshareFormatException('recipient must be an object');
      }
      r.onlyFields({'github', 'device', 'nonce', 'wrapped_key'},
          what: 'recipient');
      recipients.add(RecipientEntry(
        github: r.field<String>('github', context: 'recipient'),
        device: r.field<String>('device', context: 'recipient'),
        nonce: b64Decode(r.field<String>('nonce', context: 'recipient'),
            field: 'recipient.nonce'),
        wrappedKey: b64Decode(
            r.field<String>('wrapped_key', context: 'recipient'),
            field: 'recipient.wrapped_key'),
      ));
    }

    final label = j['label'];
    if (label != null && label is! String) {
      throw const EnvshareFormatException('label must be a string');
    }
    if (j.containsKey('label') && label == null) {
      throw const EnvshareFormatException('omit label instead of null');
    }

    final from = EnvelopeSender(
      github: fromJson.field<String>('github', context: 'from'),
      device: fromJson.field<String>('device', context: 'from'),
    );
    final env = Envelope(
      id: j.field<String>('id'),
      from: from,
      created: parseTimestamp(j.field<String>('created'), field: 'created'),
      expires: parseTimestamp(j.field<String>('expires'), field: 'expires'),
      label: label as String?,
      epk: b64Decode(j.field<String>('epk'), field: 'epk'),
      recipients: recipients,
      nonce: b64Decode(j.field<String>('nonce'), field: 'nonce'),
      ciphertext: b64Decode(j.field<String>('ciphertext'), field: 'ciphertext'),
      sig: b64Decode(j.field<String>('sig'), field: 'sig'),
    );
    // Anything the constructors normalised (uppercase usernames, for one)
    // shows up here, so encode(decode(x)) == canonical(x) always holds.
    if (canonicalJson(env.toJson()) != canonicalJson(j)) {
      throw const EnvshareFormatException('envelope is not canonical');
    }
    return env;
  }
}
