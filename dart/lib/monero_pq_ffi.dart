/// The FFI boundary to the C ABI of the hybrid envelope, documented as the dart consumer
/// takes it.
///
/// The boundary holds five functions and one struct. The struct is the key pair: four
/// pointers with their lengths (the X25519 and the ML-KEM-768 halves, public and private),
/// which the C implementation fills through [MoneroPq.generateKeypair] and the caller
/// releases through [MoneroPq.freeKeypair] -- the memory is the C side's, and the dart
/// side never holds it past the release. The bytes the seal and the open answer are
/// allocated by the C side and released through [MoneroPq.freeBytes]; a caller that
/// forgets the release leaks, which the boundary does not hide.
///
/// The errors: every function answers MONERO_OK or MONERO_ERROR, and the error's text
/// travels through [MoneroPq.lastError] -- the uniform failure of the C implementation,
/// one message for every rejection. The dart side maps it to a single exception type, so
/// the dart consumer's catch is uniform too.
library;

import 'dart:ffi';
import 'package:ffi/ffi.dart';
import 'dart:io';
import 'dart:typed_data';

final class MoneroPqKeypair extends Struct {
  external Pointer<Uint8> x25519Public;
  @IntPtr()
  external int x25519PublicLength;
  external Pointer<Uint8> x25519Private;
  @IntPtr()
  external int x25519PrivateLength;
  external Pointer<Uint8> mlkem768Public;
  @IntPtr()
  external int mlkem768PublicLength;
  external Pointer<Uint8> mlkem768Private;
  @IntPtr()
  external int mlkem768PrivateLength;
}

/// The four-way key pair as the C ABI holds it: the triple's three halves plus the
/// code-based HQC half of the vendored liboqs.
final class MoneroPqQuadKeypair extends Struct {
  external Pointer<Uint8> x25519Public;
  @IntPtr()
  external int x25519PublicLength;
  external Pointer<Uint8> x25519Private;
  @IntPtr()
  external int x25519PrivateLength;
  external Pointer<Uint8> mlkem768Public;
  @IntPtr()
  external int mlkem768PublicLength;
  external Pointer<Uint8> mlkem768Private;
  @IntPtr()
  external int mlkem768PrivateLength;
  external Pointer<Uint8> mlkem1024Public;
  @IntPtr()
  external int mlkem1024PublicLength;
  external Pointer<Uint8> mlkem1024Private;
  @IntPtr()
  external int mlkem1024PrivateLength;
  external Pointer<Uint8> hqcPublic;
  @IntPtr()
  external int hqcPublicLength;
  external Pointer<Uint8> hqcPrivate;
  @IntPtr()
  external int hqcPrivateLength;
}

const int moneroOk = 0;
const int moneroError = 1;

class MoneroPqException implements Exception {
  final String message;
  MoneroPqException(this.message);
  @override
  String toString() => message;
}

/// The envelope through the C ABI: generate, seal, open, release.
class MoneroPq {
  final DynamicLibrary _lib;

  MoneroPq._(this._lib);

  /// Opens the shared library the environment names, or the default build path.
  factory MoneroPq({String? libraryPath}) {
    final path = libraryPath ??
        Platform.environment['MONERO_C_LIBRARY'] ??
        '/Users/SZhang/Desktop/workspace/others/PQ-XMR-cryptography/monero-c-pq-worktree/build/libmonero_c.dylib';
    return MoneroPq._(DynamicLibrary.open(path));
  }

  Pointer<Uint8> _bytes(Uint8List data) {
    final out = malloc<Uint8>(data.length);
    for (var i = 0; i < data.length; i++) {
      out[i] = data[i];
    }
    return out;
  }

  Uint8List _deref(Pointer<Uint8> pointer, int length) {
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      out[i] = pointer[i];
    }
    return out;
  }

  String lastError() {
    final fn = _lib.lookupFunction<Pointer<Utf8> Function(Pointer<Utf8>),
        Pointer<Utf8> Function(Pointer<Utf8>)>('monero_last_error');
    final text = fn(nullptr);
    return text == nullptr ? '' : text.toDartString();
  }

  /// Generates a key pair into the struct the caller holds.
  Pointer<MoneroPqKeypair> generateKeypair() {
    final fn = _lib.lookupFunction<Int32 Function(Pointer<MoneroPqKeypair>),
        int Function(Pointer<MoneroPqKeypair>)>('monero_pq_generate_keypair');
    final keypair = malloc<MoneroPqKeypair>();
    if (fn(keypair) != moneroOk) {
      throw MoneroPqException('the keypair did not generate: ${lastError()}');
    }
    return keypair;
  }

  /// Releases the key pair's memory -- the dart side never holds it past this call.
  void freeKeypair(Pointer<MoneroPqKeypair> keypair) {
    final fn = _lib.lookupFunction<Void Function(Pointer<MoneroPqKeypair>),
        void Function(Pointer<MoneroPqKeypair>)>('monero_pq_free_keypair');
    fn(keypair);
  }

  /// Generates the four-way key pair: the triple's three halves plus the code-based hqc.
  Pointer<MoneroPqQuadKeypair> generateQuadKeypair() {
    final fn = _lib.lookupFunction<Int32 Function(Pointer<MoneroPqQuadKeypair>),
        int Function(Pointer<MoneroPqQuadKeypair>)>('monero_pq_generate_quad_keypair');
    final keypair = malloc<MoneroPqQuadKeypair>();
    if (fn(keypair) != moneroOk) {
      throw MoneroPqException('the quad keypair did not generate: ${lastError()}');
    }
    return keypair;
  }

  /// Releases the four-way key pair's memory.
  void freeQuadKeypair(Pointer<MoneroPqQuadKeypair> keypair) {
    final fn = _lib.lookupFunction<Void Function(Pointer<MoneroPqQuadKeypair>),
        void Function(Pointer<MoneroPqQuadKeypair>)>('monero_pq_free_quad_keypair');
    fn(keypair);
  }

  /// Seals the plaintext with the four-way combiner, binding the associated data.
  Uint8List encryptQuad(Uint8List plaintext, Pointer<MoneroPqQuadKeypair> recipient,
      {Uint8List? aad}) {
    final fn = _lib.lookupFunction<
        Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Pointer<Uint8>>, Pointer<IntPtr>),
        int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
            Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
            Pointer<Pointer<Uint8>>, Pointer<IntPtr>)>('monero_pq_encrypt_quad');
    final plaintextPtr = _bytes(plaintext);
    final aadPtr = aad == null ? nullptr : _bytes(aad);
    final envelope = malloc<Pointer<Uint8>>();
    final envelopeLength = malloc<IntPtr>();
    try {
      if (fn(recipient.ref.x25519Public, recipient.ref.x25519PublicLength,
              recipient.ref.mlkem768Public, recipient.ref.mlkem768PublicLength,
              recipient.ref.mlkem1024Public, recipient.ref.mlkem1024PublicLength,
              recipient.ref.hqcPublic, recipient.ref.hqcPublicLength,
              plaintextPtr, plaintext.length, aadPtr, aad?.length ?? 0,
              envelope, envelopeLength) != moneroOk) {
        throw MoneroPqException('the quad envelope did not seal: ${lastError()}');
      }
      return Uint8List.fromList(envelope.value.asTypedList(envelopeLength.value));
    } finally {
      if (envelope.value != nullptr) freeBytes(envelope.value);
      malloc.free(envelope);
      malloc.free(envelopeLength);
      if (aadPtr != nullptr) malloc.free(aadPtr);
      malloc.free(plaintextPtr);
    }
  }

  /// Opens an envelope that [encryptQuad] sealed, with the four-way private halves.
  Uint8List decryptQuad(Uint8List envelope, Pointer<MoneroPqQuadKeypair> recipient,
      {Uint8List? aad}) {
    final fn = _lib.lookupFunction<
        Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Pointer<Uint8>>, Pointer<IntPtr>),
        int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
            Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
            Pointer<Pointer<Uint8>>, Pointer<IntPtr>)>('monero_pq_decrypt_quad');
    final envelopePtr = _bytes(envelope);
    final aadPtr = aad == null ? nullptr : _bytes(aad);
    final opened = malloc<Pointer<Uint8>>();
    final openedLength = malloc<IntPtr>();
    try {
      if (fn(recipient.ref.x25519Private, recipient.ref.x25519PrivateLength,
              recipient.ref.mlkem768Private, recipient.ref.mlkem768PrivateLength,
              recipient.ref.mlkem1024Private, recipient.ref.mlkem1024PrivateLength,
              recipient.ref.hqcPrivate, recipient.ref.hqcPrivateLength,
              envelopePtr, envelope.length, aadPtr, aad?.length ?? 0,
              opened, openedLength) != moneroOk) {
        throw MoneroPqException('the quad envelope did not open: ${lastError()}');
      }
      return Uint8List.fromList(opened.value.asTypedList(openedLength.value));
    } finally {
      if (opened.value != nullptr) freeBytes(opened.value);
      malloc.free(opened);
      malloc.free(openedLength);
      if (aadPtr != nullptr) malloc.free(aadPtr);
      malloc.free(envelopePtr);
    }
  }

  /// Releases the bytes the seal or the open answered.
  void freeBytes(Pointer<Uint8> bytes) {
    final fn = _lib.lookupFunction<Void Function(Pointer<Uint8>),
        void Function(Pointer<Uint8>)>('monero_pq_free_bytes');
    fn(bytes);
  }

  /// Seals the plaintext to the recipient the key pair names, binding the associated data.
  Uint8List encrypt(Uint8List plaintext, Pointer<MoneroPqKeypair> recipient,
      {Uint8List? aad}) {
    final fn = _lib.lookupFunction<
        Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Pointer<Uint8>>, Pointer<IntPtr>),
        int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
            Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<IntPtr>)>(
        'monero_pq_encrypt');
    final plaintextPtr = _bytes(plaintext);
    final aadBytes = aad ?? Uint8List(0);
    final aadPtr = aadBytes.isEmpty ? nullptr : _bytes(aadBytes);
    final out = malloc<Pointer<Uint8>>();
    final outLength = malloc<IntPtr>();
    out.value = nullptr;
    try {
      if (fn(
              recipient.ref.x25519Public,
              recipient.ref.x25519PublicLength,
              recipient.ref.mlkem768Public,
              recipient.ref.mlkem768PublicLength,
              plaintextPtr,
              plaintext.length,
              aadPtr,
              aadBytes.length,
              out,
              outLength) !=
          moneroOk) {
        throw MoneroPqException('the envelope did not seal: ${lastError()}');
      }
      return _deref(out.value, outLength.value);
    } finally {
      // the c side allocates only on success; a rejected call leaves the null, which frees
      // nothing -- freeing an uninitialized pointer is the crash the guard prevents
      if (out.value != nullptr) freeBytes(out.value);
      malloc.free(out);
      malloc.free(outLength);
      malloc.free(plaintextPtr);
      if (aadPtr != nullptr) malloc.free(aadPtr);
    }
  }

  /// Opens the envelope with the recipient's private halves, answering the plaintext.
  Uint8List decrypt(Uint8List envelope, Pointer<MoneroPqKeypair> recipient,
      {Uint8List? aad}) {
    final fn = _lib.lookupFunction<
        Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr,
            Pointer<Pointer<Uint8>>, Pointer<IntPtr>),
        int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
            Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<IntPtr>)>(
        'monero_pq_decrypt');
    final envelopePtr = _bytes(envelope);
    final aadBytes = aad ?? Uint8List(0);
    final aadPtr = aadBytes.isEmpty ? nullptr : _bytes(aadBytes);
    final out = malloc<Pointer<Uint8>>();
    final outLength = malloc<IntPtr>();
    out.value = nullptr;
    try {
      if (fn(
              recipient.ref.x25519Private,
              recipient.ref.x25519PrivateLength,
              recipient.ref.mlkem768Private,
              recipient.ref.mlkem768PrivateLength,
              envelopePtr,
              envelope.length,
              aadPtr,
              aadBytes.length,
              out,
              outLength) !=
          moneroOk) {
        throw MoneroPqException('the envelope did not open: ${lastError()}');
      }
      return _deref(out.value, outLength.value);
    } finally {
      // the same guard: a rejected open answers no bytes to free
      if (out.value != nullptr) freeBytes(out.value);
      malloc.free(out);
      malloc.free(outLength);
      malloc.free(envelopePtr);
      if (aadPtr != nullptr) malloc.free(aadPtr);
    }
  }
}

/// Reads a hex string into bytes.
Uint8List hexToBytes(String hex) {
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}
