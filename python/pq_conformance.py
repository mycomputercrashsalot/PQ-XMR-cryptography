"""the FFI binding to the C ABI of the hybrid envelope, and the conformance runner that reads the
same vectors every language of the program holds.

the binding marshals the envelope's key pair, seal, and open through the shared library of
monero-c, whose cryptography the c implementation owns. the runner reads the universal vector
format from ../vectors and answers each one: the official known-answer suites are the c
implementation's own to hold (its static-link test does), so this runner proves the fixtures and
the negatives through the FFI, which is the path a python consumer of the monero libraries takes.

    python3 pq_conformance.py            runs the conformance suite
    MONERO_C_LIBRARY=path/libmonero_c.so names the library to load
"""

import ctypes
import json
import os
import sys

# the library of the c implementation, which the environment names or the default builds hold
LIBRARY = os.environ.get(
    "MONERO_C_LIBRARY",
    "/Users/SZhang/Desktop/workspace/others/PQ-XMR-cryptography/monero-c-pq-worktree/build/libmonero_c.dylib",
)

MONERO_OK = 0
MONERO_ERROR = 1


class MoneroPqKeypair(ctypes.Structure):
    """the hybrid key pair as the C ABI holds it: four pointers with their lengths"""

    _fields_ = [
        ("x25519_public", ctypes.POINTER(ctypes.c_uint8)),
        ("x25519_public_length", ctypes.c_size_t),
        ("x25519_private", ctypes.POINTER(ctypes.c_uint8)),
        ("x25519_private_length", ctypes.c_size_t),
        ("mlkem768_public", ctypes.POINTER(ctypes.c_uint8)),
        ("mlkem768_public_length", ctypes.c_size_t),
        ("mlkem768_private", ctypes.POINTER(ctypes.c_uint8)),
        ("mlkem768_private_length", ctypes.c_size_t),
    ]


class MoneroPqQuadKeypair(ctypes.Structure):
    """the four-way key pair as the C ABI holds it: eight pointers with their lengths, the
    triple's three halves plus the code-based hqc half of the vendored liboqs"""

    _fields_ = [
        ("x25519_public", ctypes.POINTER(ctypes.c_uint8)),
        ("x25519_public_length", ctypes.c_size_t),
        ("x25519_private", ctypes.POINTER(ctypes.c_uint8)),
        ("x25519_private_length", ctypes.c_size_t),
        ("mlkem768_public", ctypes.POINTER(ctypes.c_uint8)),
        ("mlkem768_public_length", ctypes.c_size_t),
        ("mlkem768_private", ctypes.POINTER(ctypes.c_uint8)),
        ("mlkem768_private_length", ctypes.c_size_t),
        ("mlkem1024_public", ctypes.POINTER(ctypes.c_uint8)),
        ("mlkem1024_public_length", ctypes.c_size_t),
        ("mlkem1024_private", ctypes.POINTER(ctypes.c_uint8)),
        ("mlkem1024_private_length", ctypes.c_size_t),
        ("hqc_public", ctypes.POINTER(ctypes.c_uint8)),
        ("hqc_public_length", ctypes.c_size_t),
        ("hqc_private", ctypes.POINTER(ctypes.c_uint8)),
        ("hqc_private_length", ctypes.c_size_t),
    ]


class MoneroPq:
    """the envelope through the C ABI: generate, seal, open, and release"""

    def __init__(self, library_path: str = LIBRARY):
        self.lib = ctypes.CDLL(library_path)
        self.lib.monero_pq_generate_keypair.argtypes = [ctypes.POINTER(MoneroPqKeypair)]
        self.lib.monero_pq_generate_keypair.restype = ctypes.c_int
        self.lib.monero_pq_encrypt.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)), ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.monero_pq_encrypt.restype = ctypes.c_int
        self.lib.monero_pq_decrypt.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)), ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.monero_pq_decrypt.restype = ctypes.c_int
        self.lib.monero_pq_free_keypair.argtypes = [ctypes.POINTER(MoneroPqKeypair)]
        self.lib.monero_pq_free_keypair.restype = None
        self.lib.monero_pq_free_bytes.argtypes = [ctypes.POINTER(ctypes.c_uint8)]
        self.lib.monero_pq_free_bytes.restype = None

        # the four-way combiner: the quad keypair, its seal and open, its release
        self.lib.monero_pq_generate_quad_keypair.argtypes = [ctypes.POINTER(MoneroPqQuadKeypair)]
        self.lib.monero_pq_generate_quad_keypair.restype = ctypes.c_int
        self.lib.monero_pq_free_quad_keypair.argtypes = [ctypes.POINTER(MoneroPqQuadKeypair)]
        self.lib.monero_pq_free_quad_keypair.restype = None
        self.lib.monero_pq_encrypt_quad.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)), ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.monero_pq_encrypt_quad.restype = ctypes.c_int
        self.lib.monero_pq_decrypt_quad.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)), ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.monero_pq_decrypt_quad.restype = ctypes.c_int

    @staticmethod
    def _bytes(data: bytes) -> ctypes.POINTER(ctypes.c_uint8):
        return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)

    def generate_keypair(self) -> MoneroPqKeypair:
        """generates a key pair into the struct the caller holds, which the c implementation
        fills and the caller releases through monero_pq_free_keypair"""
        keypair = MoneroPqKeypair()
        if self.lib.monero_pq_generate_keypair(ctypes.byref(keypair)) != MONERO_OK:
            raise RuntimeError("the keypair did not generate: " + self._last_error())
        return keypair

    def _last_error(self) -> str:
        self.lib.monero_last_error.argtypes = [ctypes.POINTER(ctypes.c_char)]
        self.lib.monero_last_error.restype = ctypes.c_char_p
        return (self.lib.monero_last_error(None) or b"").decode()

    def encrypt(self, plaintext: bytes, recipient: MoneroPqKeypair, aad: bytes = b"") -> bytes:
        envelope = ctypes.POINTER(ctypes.c_uint8)()
        envelope_length = ctypes.c_size_t()
        if self.lib.monero_pq_encrypt(
            recipient.x25519_public, recipient.x25519_public_length,
            recipient.mlkem768_public, recipient.mlkem768_public_length,
            self._bytes(plaintext), len(plaintext),
            self._bytes(aad) if aad else None, len(aad),
            ctypes.byref(envelope), ctypes.byref(envelope_length),
        ) != MONERO_OK:
            raise RuntimeError("the envelope did not seal: " + self._last_error())
        try:
            return ctypes.string_at(envelope, envelope_length.value)
        finally:
            self.lib.monero_pq_free_bytes(envelope)

    def decrypt(self, envelope: bytes, recipient: MoneroPqKeypair, aad: bytes = b"") -> bytes:
        opened = ctypes.POINTER(ctypes.c_uint8)()
        opened_length = ctypes.c_size_t()
        if self.lib.monero_pq_decrypt(
            recipient.x25519_private, recipient.x25519_private_length,
            recipient.mlkem768_private, recipient.mlkem768_private_length,
            self._bytes(envelope), len(envelope),
            self._bytes(aad) if aad else None, len(aad),
            ctypes.byref(opened), ctypes.byref(opened_length),
        ) != MONERO_OK:
            raise RuntimeError("the envelope did not open: " + self._last_error())
        try:
            return ctypes.string_at(opened, opened_length.value)
        finally:
            self.lib.monero_pq_free_bytes(opened)

    def generate_quad_keypair(self) -> MoneroPqQuadKeypair:
        """generates the four-way key pair: the triple's three halves plus the code-based
        hqc half, which the caller releases through monero_pq_free_quad_keypair"""
        keypair = MoneroPqQuadKeypair()
        if self.lib.monero_pq_generate_quad_keypair(ctypes.byref(keypair)) != MONERO_OK:
            raise RuntimeError("the quad keypair did not generate: " + self._last_error())
        return keypair

    def free_quad_keypair(self, keypair: MoneroPqQuadKeypair) -> None:
        self.lib.monero_pq_free_quad_keypair(ctypes.byref(keypair))

    def encrypt_quad(self, plaintext: bytes, recipient: MoneroPqQuadKeypair, aad: bytes = b"") -> bytes:
        envelope = ctypes.POINTER(ctypes.c_uint8)()
        envelope_length = ctypes.c_size_t()
        if self.lib.monero_pq_encrypt_quad(
            recipient.x25519_public, recipient.x25519_public_length,
            recipient.mlkem768_public, recipient.mlkem768_public_length,
            recipient.mlkem1024_public, recipient.mlkem1024_public_length,
            recipient.hqc_public, recipient.hqc_public_length,
            self._bytes(plaintext), len(plaintext),
            self._bytes(aad) if aad else None, len(aad),
            ctypes.byref(envelope), ctypes.byref(envelope_length),
        ) != MONERO_OK:
            raise RuntimeError("the quad envelope did not seal: " + self._last_error())
        try:
            return ctypes.string_at(envelope, envelope_length.value)
        finally:
            self.lib.monero_pq_free_bytes(envelope)

    def decrypt_quad(self, envelope: bytes, recipient: MoneroPqQuadKeypair, aad: bytes = b"") -> bytes:
        opened = ctypes.POINTER(ctypes.c_uint8)()
        opened_length = ctypes.c_size_t()
        if self.lib.monero_pq_decrypt_quad(
            recipient.x25519_private, recipient.x25519_private_length,
            recipient.mlkem768_private, recipient.mlkem768_private_length,
            recipient.mlkem1024_private, recipient.mlkem1024_private_length,
            recipient.hqc_private, recipient.hqc_private_length,
            self._bytes(envelope), len(envelope),
            self._bytes(aad) if aad else None, len(aad),
            ctypes.byref(opened), ctypes.byref(opened_length),
        ) != MONERO_OK:
            raise RuntimeError("the quad envelope did not open: " + self._last_error())
        try:
            return ctypes.string_at(opened, opened_length.value)
        finally:
            self.lib.monero_pq_free_bytes(opened)

    def free_keypair(self, keypair: MoneroPqKeypair) -> None:
        """releases a key pair that generate_keypair filled. a key pair whose buffers the caller
        built (keypair_from_bytes) never goes through it: those buffers are the caller's own"""
        self.lib.monero_pq_free_keypair(ctypes.byref(keypair))

    def keypair_from_bytes(self, x25519_public: bytes, x25519_private: bytes,
                           mlkem768_public: bytes, mlkem768_private: bytes) -> MoneroPqKeypair:
        """holds the fixture's key pair, whose bytes every implementation shares"""
        return MoneroPqKeypair(
            self._bytes(x25519_public), len(x25519_public),
            self._bytes(x25519_private), len(x25519_private),
            self._bytes(mlkem768_public), len(mlkem768_public),
            self._bytes(mlkem768_private), len(mlkem768_private),
        )


def vectors_dir() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors")


def run_conformance() -> int:
    pq = MoneroPq()
    checks = 0

    # the fixture: the key pair, the envelope, and the payload that every implementation holds
    with open(os.path.join(vectors_dir(), "hybrid-envelope-fixture.json")) as f:
        fixture = json.load(f)
    inputs = fixture["input"]
    keypair = pq.keypair_from_bytes(
        bytes.fromhex(inputs["x25519PublicKey"]),
        bytes.fromhex(inputs["x25519PrivateKey"]),
        bytes.fromhex(inputs["mlkemPublicKey"]),
        bytes.fromhex(inputs["mlkemPrivateKey"]),
    )
    aad = inputs["aad"].encode()
    plaintext = bytes.fromhex(fixture["expected"]["plaintext"])

    # the envelopes of the three implementations, which this reader must open to the same payload
    for name in ("hybrid-envelope-fixture.json", "hybrid-envelope-rust-fixture.json",
                 "hybrid-envelope-c-fixture.json"):
        with open(os.path.join(vectors_dir(), name)) as f:
            vector = json.load(f)
        envelope = bytes.fromhex(vector["input"]["envelope"])
        opened = pq.decrypt(envelope, keypair, aad)
        assert opened == plaintext, f"{name} did not open to the payload the fixture names"
        checks += 1
        print(f"ok   the fixture {name} opens through the ffi")

    # the seal of this binding, which the same recipient answers
    sealed = pq.encrypt(plaintext, keypair, aad)
    reopened = pq.decrypt(sealed, keypair, aad)
    assert reopened == plaintext, "what the ffi sealed did not open"
    checks += 1
    print("ok   the seal of the ffi round trips")

    # the negatives: the tampered envelopes no opener may survive
    negatives = 0
    for name in sorted(os.listdir(vectors_dir())):
        if not name.startswith("hybrid-envelope-reject-"):
            continue
        with open(os.path.join(vectors_dir(), name)) as f:
            vector = json.load(f)
        assert vector["failureMode"] == "uniform-rejection", f"{name} names its failure"
        envelope = bytes.fromhex(vector["input"]["envelope"])
        try:
            pq.decrypt(envelope, keypair, aad)
            raise AssertionError(f"{name} opened")
        except RuntimeError:
            pass
        negatives += 1
    assert negatives >= 8, f"the negative vectors of the suite, which the runner counted {negatives} of"
    checks += negatives
    print(f"ok   the {negatives} negative vectors answer the uniform rejection")

    # the round trip of a fresh key pair, across the sizes the format's four-byte prefix allows
    for size in (0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 1023, 1024, 4096):
        recipient = pq.generate_keypair()
        payload = bytes((i * 7 + size) % 256 for i in range(size))
        binding = b"the associated data of the ffi"
        envelope = pq.encrypt(payload, recipient, binding)
        opened = pq.decrypt(envelope, recipient, binding)
        assert opened == payload, f"round of size {size}"
        pq.free_keypair(recipient)
        checks += 1
    print("ok   the round trips across the thirteen sizes")

    # the four-way combiner through the ffi: the fresh quad key pair, the round trip, the
    # version byte, and the rejections a python consumer of the entry answers
    quad = pq.generate_quad_keypair()
    payload = b"the payload of the four-way combiner"
    binding = b"the quad binding"
    envelope = pq.encrypt_quad(payload, quad, binding)
    assert envelope[0] == 0x06, "the quad envelope's version byte"
    opened = pq.decrypt_quad(envelope, quad, binding)
    assert opened == payload, "the quad round trip"
    checks += 2
    try:
        pq.decrypt_quad(envelope, quad, b"the wrong binding")
        raise AssertionError("the wrong binding opened")
    except RuntimeError:
        checks += 1
    tampered = bytearray(envelope)
    tampered[len(envelope) // 2] ^= 0x41
    try:
        pq.decrypt_quad(bytes(tampered), quad, binding)
        raise AssertionError("the tampered envelope opened")
    except RuntimeError:
        checks += 1
    pq.free_quad_keypair(quad)
    print("ok   the four-way combiner: the round trip, the version, the rejections")

    print(f"{checks} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(run_conformance())
