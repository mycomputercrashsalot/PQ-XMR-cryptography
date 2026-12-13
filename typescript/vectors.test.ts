// the typescript runner of the conformance corpus: the same vector files every language of
// the program holds, consumed -- parsed, field-checked, and length-pinned -- without
// re-implementing the format. the cryptography itself is the kotlin's, the rust's, and the
// c's to run; this runner proves the corpus travels: a stranger's typescript tooling reads
// the vectors and holds the contract.

import { describe, expect, it } from "vitest"
import { readFileSync, readdirSync } from "node:fs"
import { join } from "node:path"
import { constantTimeEquals } from "./constantTime"

const VECTORS_DIR = join(__dirname, "..", "vectors")

// the format constants of the registry, pinned here as everywhere: the lengths the
// implementations hold, named once and checked in every consumer
const X25519_PUBLIC_LENGTH = 44
const MLKEM768_CIPHERTEXT_LENGTH = 1088
const MLKEM1024_CIPHERTEXT_LENGTH = 1568
const NONCE_LENGTH = 12
// the hqc leg of the four-way combiner holds two vintages in the corpus, both named: the
// anchor is the c lane's liboqs 0.16 round-4 shapes, the captured pairs the rust lane's
// oqs 0.13 round-3 shapes -- the skew the implementations' docs name
const HQC128_PUBLIC_LENGTH_ROUND4 = 2241
const HQC128_PRIVATE_LENGTH_ROUND4 = 2321
const HQC128_CIPHERTEXT_LENGTH = 4433
const HQC128_SHARED_SECRET_LENGTH_ROUND4 = 32
const HQC128_PUBLIC_LENGTH_ROUND3 = 2249
const HQC128_PRIVATE_LENGTH_ROUND3 = 2305
const HQC128_SHARED_SECRET_LENGTH_ROUND3 = 64

const hexToBytes = (hex: string): Uint8Array => {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

describe("the vector corpus travels", () => {
  const files = readdirSync(VECTORS_DIR).filter((name) => name.endsWith(".json"))
  const katFiles = files.filter((name) => /count-\d+\.json$/.test(name))
  const negatives = files.filter((name) => name.includes("-reject-"))

  it("holds the known-answer suites", () => {
    for (const name of katFiles) {
      const parsed = JSON.parse(readFileSync(join(VECTORS_DIR, name), "utf-8"))
      expect(parsed, name).toBeTruthy()
    }
    expect(katFiles.length).toBeGreaterThanOrEqual(40)
  })

  it("holds the negative vectors", () => {
    for (const name of negatives) {
      const parsed = JSON.parse(readFileSync(join(VECTORS_DIR, name), "utf-8"))
      expect(parsed, name).toBeTruthy()
    }
    expect(negatives.length).toBeGreaterThanOrEqual(8)
  })

  it("holds the fixtures with their pinned lengths", () => {
    const v2 = JSON.parse(readFileSync(join(VECTORS_DIR, "v2-fixture.json"), "utf-8"))
    expect(hexToBytes(v2.input.x25519PublicKey).length).toBe(X25519_PUBLIC_LENGTH)
    expect(hexToBytes(v2.input.mlkemPublicKey).length).toBe(1184)
    const v3 = JSON.parse(readFileSync(join(VECTORS_DIR, "v3-fixture.json"), "utf-8"))
    expect(hexToBytes(v3.input.x25519PublicKey).length).toBe(X25519_PUBLIC_LENGTH)
    expect(hexToBytes(v3.input.mlkem768PublicKey).length).toBe(1184)
    expect(hexToBytes(v3.input.mlkem1024PublicKey).length).toBe(1568)

    // the v3 envelope's own walk, the pure byte logic the format defines: the version, then
    // the length-prefixed fields, pinned to the constants every implementation holds -- the
    // consumer parses the frame without running the cryptography
    const envelope = hexToBytes(v3.input.envelope)
    expect(envelope[0]).toBe(0x03)
    let cursor = 1
    const field = (): Uint8Array => {
      const length = (envelope[cursor] << 24) | (envelope[cursor + 1] << 16) |
        (envelope[cursor + 2] << 8) | envelope[cursor + 3]
      const out = envelope.slice(cursor + 4, cursor + 4 + length)
      cursor += 4 + length
      return out
    }
    expect(field().length).toBe(X25519_PUBLIC_LENGTH)
    expect(field().length).toBe(MLKEM768_CIPHERTEXT_LENGTH)
    expect(field().length).toBe(MLKEM1024_CIPHERTEXT_LENGTH)
    expect(field().length).toBe(NONCE_LENGTH)
    field()
    expect(cursor).toBe(envelope.length)
  })

  it("holds the hqc vectors of the four-way combiner", () => {
    // the anchored vector: the deterministic kat triple whose digest pins to the recorded
    // submission-derived expectation, its lengths the round-4 shapes
    const anchor = JSON.parse(readFileSync(join(VECTORS_DIR, "hqc-128-nist-anchor-count-0000.json"), "utf-8"))
    expect(hexToBytes(anchor.input.publicKey).length).toBe(HQC128_PUBLIC_LENGTH_ROUND4)
    expect(hexToBytes(anchor.input.privateKey).length).toBe(HQC128_PRIVATE_LENGTH_ROUND4)
    expect(hexToBytes(anchor.input.ciphertext).length).toBe(HQC128_CIPHERTEXT_LENGTH)
    expect(hexToBytes(anchor.expected.sharedSecret).length).toBe(HQC128_SHARED_SECRET_LENGTH_ROUND4)

    // the twenty captured pairs: the rust lane's round-3 shapes, the provenance-named source
    const hqcFiles = files.filter((name) => name.startsWith("hqc-128-count-"))
    expect(hqcFiles.length).toBe(20)
    for (const name of hqcFiles) {
      const parsed = JSON.parse(readFileSync(join(VECTORS_DIR, name), "utf-8"))
      expect(hexToBytes(parsed.input.publicKey).length, name).toBe(HQC128_PUBLIC_LENGTH_ROUND3)
      expect(hexToBytes(parsed.input.ciphertext).length, name).toBe(HQC128_CIPHERTEXT_LENGTH)
      expect(hexToBytes(parsed.expected.sharedSecret).length, name).toBe(HQC128_SHARED_SECRET_LENGTH_ROUND3)
    }
  })

  it("holds the per-lane quad fixtures' field map", () => {
    // the two lanes' quad fixtures: the vintage skew keeps the crypto apart (the ss
    // lengths differ), but the field map is the agreement the corpus pins -- the version
    // byte, the four length-prefixed ciphertext fields, the nonce, the sealed payload
    const walk = (name: string): void => {
      const parsed = JSON.parse(readFileSync(join(VECTORS_DIR, name), "utf-8"))
      const envelope = hexToBytes(parsed.input.envelope)
      expect(envelope[0], `${name}: the version byte`).toBe(0x06)
      let cursor = 1
      const field = (): number => {
        const length = (envelope[cursor] << 24) | (envelope[cursor + 1] << 16) |
          (envelope[cursor + 2] << 8) | envelope[cursor + 3]
        cursor += 4 + length
        return length
      }
      expect(field(), `${name}: the x25519 public key`).toBe(X25519_PUBLIC_LENGTH)
      expect(field(), `${name}: the ml-kem-768 ciphertext`).toBe(MLKEM768_CIPHERTEXT_LENGTH)
      expect(field(), `${name}: the ml-kem-1024 ciphertext`).toBe(MLKEM1024_CIPHERTEXT_LENGTH)
      expect(field(), `${name}: the hqc ciphertext, the length both vintages share`).toBe(HQC128_CIPHERTEXT_LENGTH)
      expect(field(), `${name}: the gcm nonce`).toBe(NONCE_LENGTH)
      expect(field(), `${name}: the sealed payload and the tag together`).toBe(46 + 16)
      expect(cursor, `${name}: nothing trails the seal`).toBe(envelope.length)
    }
    walk("quad-kotlin-fixture.json")
    walk("quad-c-fixture.json")
  })

  it("holds the corpus attestation over the manifest of every file", () => {
    const attestation = JSON.parse(
      readFileSync(join(VECTORS_DIR, "CORPUS-ATTESTATION.json"), "utf-8"))
    expect(attestation.entries.length).toBe(files.length - 1)
    expect(attestation.signature).toBeTruthy()
  })
})

describe("the constant-time comparison", () => {
  it("answers equal arrays true and any single difference false, walking every byte", () => {
    const left = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])
    const same = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])
    const oneDifference = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 9])
    expect(constantTimeEquals(left, same)).toBe(true)
    expect(constantTimeEquals(left, oneDifference)).toBe(false)
    expect(constantTimeEquals(left, new Uint8Array([1, 2, 3]))).toBe(false)
  })
})
