import 'dart:typed_data';

import '../errors.dart';

/// Payloads are padded to a multiple of this many bytes so the ciphertext
/// length shows only a size range.
const int paddingBlock = 256;

/// ISO/IEC 7816-4 padding (the scheme of libsodium's `sodium_pad`): append
/// 0x80, then zeros up to the next multiple of [block]. Always adds at least
/// one byte, so unpadding is unambiguous.
Uint8List pad(List<int> data, {int block = paddingBlock}) {
  final padded = (data.length ~/ block + 1) * block;
  final out = Uint8List(padded)..setRange(0, data.length, data);
  out[data.length] = 0x80;
  return out;
}

Uint8List unpad(List<int> data, {int block = paddingBlock}) {
  if (data.isEmpty || data.length % block != 0) {
    throw const EnvshareFormatException('padded payload has a bad length');
  }
  var i = data.length - 1;
  // The marker is within the last block; anything else is malformed.
  final floor = data.length - block;
  while (i >= floor && data[i] == 0) {
    i--;
  }
  if (i < floor || data[i] != 0x80) {
    throw const EnvshareFormatException('payload padding is malformed');
  }
  return Uint8List.fromList(data.sublist(0, i));
}
