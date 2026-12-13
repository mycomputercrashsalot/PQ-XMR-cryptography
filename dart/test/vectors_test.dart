// the dart runner of the conformance corpus: the same vector files every language holds,
// consumed through the FFI boundary -- the fixtures open through the C ABI, the negatives
// answer the uniform failure, and the corpus's shape holds (the counts, the attestation).

import 'dart:convert';
import 'dart:ffi';
import 'package:ffi/ffi.dart';
import 'dart:io';
import 'dart:typed_data';

import 'package:monero_pq_conformance/monero_pq_ffi.dart';
import 'package:test/test.dart';

/// Copies the bytes into the ffi heap the struct's pointers need.
Pointer<Uint8> mallocBytes(Uint8List data) {
  final out = malloc<Uint8>(data.length);
  for (var i = 0; i < data.length; i++) {
    out[i] = data[i];
  }
  return out;
}

void main() {
  final vectorsDir =
      Platform.environment['VECTORS_DIR'] ?? '../vectors';
  final pq = MoneroPq();

  Map<String, dynamic> readJson(String name) =>
      jsonDecode(File('$vectorsDir/$name').readAsStringSync()) as Map<String, dynamic>;

  test('the hybrid fixture opens through the ffi', () {
    final fixture = readJson('hybrid-envelope-fixture.json');
    final input = fixture['input'] as Map<String, dynamic>;
    final envelope = hexToBytes(input['envelope'] as String);
    final aad = utf8.encode(input['aad'] as String);
    final x25519Private = hexToBytes(input['x25519PrivateKey'] as String);
    final mlkemPrivate = hexToBytes(input['mlkemPrivateKey'] as String);

    // the keypair struct filled from the fixture's private halves through a fresh pair's
    // shell: the ffi's generate fills a pair, then the private fields are pointed at the
    // fixture's -- the boundary holds the struct, the test holds the bytes
    final keypair = pq.generateKeypair();
    final x25519Copy = mallocBytes(x25519Private);
    final mlkemCopy = mallocBytes(mlkemPrivate);
    keypair.ref.x25519Private = x25519Copy;
    keypair.ref.x25519PrivateLength = x25519Private.length;
    keypair.ref.mlkem768Private = mlkemCopy;
    keypair.ref.mlkem768PrivateLength = mlkemPrivate.length;
    try {
      final opened = pq.decrypt(envelope, keypair, aad: Uint8List.fromList(aad));
      final expected = hexToBytes(
          (fixture['expected']['plaintext'] as String));
      expect(opened, equals(expected));
    } finally {
      // the freeKeypair owns the overwritten private halves -- see the negatives' note
      pq.freeKeypair(keypair);
    }
  });

  test('the round trip holds through the ffi', () {
    final keypair = pq.generateKeypair();
    try {
      final plaintext = Uint8List.fromList(utf8.encode('the dart round trip'));
      final aad = Uint8List.fromList(utf8.encode('the dart binding'));
      final envelope = pq.encrypt(plaintext, keypair, aad: aad);
      final opened = pq.decrypt(envelope, keypair, aad: aad);
      expect(opened, equals(plaintext));
      // the wrong associated data answers the uniform failure
      expect(
          () => pq.decrypt(envelope, keypair,
              aad: Uint8List.fromList(utf8.encode('another binding'))),
          throwsA(isA<MoneroPqException>()));
    } finally {
      pq.freeKeypair(keypair);
    }
  });

  test('the negative vectors answer the uniform failure through the ffi', () {
    final negatives = Directory(vectorsDir)
        .listSync()
        .whereType<File>()
        .map((file) => file.uri.pathSegments.last)
        .where((name) => name.startsWith('hybrid-envelope-reject-'))
        .toList();
    expect(negatives.length, greaterThanOrEqualTo(8));
    for (final name in negatives) {
      final vector = readJson(name);
      // the negative names its own failure mode and carries its own keys, as every vector
      // of the corpus does -- the rejection is the named recipient's, not a stranger's
      expect(vector['failureMode'], 'uniform-rejection',
          reason: 'the negative vector $name names its failure');
      final input = vector['input'] as Map<String, dynamic>;
      final envelope = hexToBytes(input['envelope'] as String);
      final x25519Private = hexToBytes(input['x25519PrivateKey'] as String);
      final mlkemPrivate = hexToBytes(input['mlkemPrivateKey'] as String);
      final aad = Uint8List.fromList(
          utf8.encode((input['aad'] ?? '') as String));

      final keypair = pq.generateKeypair();
      final x25519Copy = mallocBytes(x25519Private);
      final mlkemCopy = mallocBytes(mlkemPrivate);
      keypair.ref.x25519Private = x25519Copy;
      keypair.ref.x25519PrivateLength = x25519Private.length;
      keypair.ref.mlkem768Private = mlkemCopy;
      keypair.ref.mlkem768PrivateLength = mlkemPrivate.length;
      try {
        expect(() => pq.decrypt(envelope, keypair, aad: aad),
            throwsA(isA<MoneroPqException>()),
            reason: 'the negative vector $name answers the uniform failure');
      } finally {
        // the freeKeypair owns the private halves now: the struct's fields were pointed at
        // these buffers, and the c side's free wipes and releases exactly what the struct
        // holds -- freeing them here too would be the double free that corrupts the heap
        // under the next vector's parse
        pq.freeKeypair(keypair);
      }
    }
  });

  test('the four-way combiner holds through the ffi', () {
    final pq = MoneroPq();
    final keypair = pq.generateQuadKeypair();
    final payload = Uint8List.fromList('the payload of the four-way combiner'.codeUnits);
    final binding = Uint8List.fromList('the quad binding'.codeUnits);
    final envelope = pq.encryptQuad(payload, keypair, aad: binding);
    expect(envelope[0], 0x06, reason: 'the quad envelope names its version byte');
    final opened = pq.decryptQuad(envelope, keypair, aad: binding);
    expect(opened, equals(payload), reason: 'the round trip answers the payload');
    expect(() => pq.decryptQuad(envelope, keypair,
            aad: Uint8List.fromList('the wrong binding'.codeUnits)),
        throwsA(isA<MoneroPqException>()),
        reason: 'the wrong binding answers the uniform failure');
    final tampered = Uint8List.fromList(envelope);
    tampered[tampered.length ~/ 2] ^= 0x41;
    expect(() => pq.decryptQuad(tampered, keypair, aad: binding),
        throwsA(isA<MoneroPqException>()),
        reason: 'the tampered envelope answers the uniform failure');
    pq.freeQuadKeypair(keypair);
  });
}
