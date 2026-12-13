"""dumps the quad fixture of the c lane: the same shape the kotlin's holds, sealed through
the c abi with the vendored liboqs's round-4 hqc shapes -- the two fixtures pin the format
agreement together while the vintage skew keeps the lanes from opening each other's quads.

    python3 quad_fixture_dump.py [the output directory]
"""

import json
import os
import sys

from pq_conformance import MoneroPq, MoneroPqQuadKeypair


def main() -> int:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "vectors")
    pq = MoneroPq()
    owner = pq.generate_quad_keypair()

    payload = b"the payload of the four-way combiner's fixture"
    aad = b"the quad fixture's binding"
    envelope = pq.encrypt_quad(payload, owner, aad)
    opened = pq.decrypt_quad(envelope, owner, aad)
    assert opened == payload, "the round trip must hold before the fixture is pinned"

    def field(ptr, length):
        return bytes(ptr[:length]).hex()

    fixture = {
        "algorithm": "quad-x25519-mlkem768-mlkem1024-hqc128-aes256gcm",
        "parameterSet": "128",
        "direction": "decrypt",
        "input": {
            "x25519PublicKey": field(owner.x25519_public, owner.x25519_public_length),
            "x25519PrivateKey": field(owner.x25519_private, owner.x25519_private_length),
            "mlkem768PublicKey": field(owner.mlkem768_public, owner.mlkem768_public_length),
            "mlkem768PrivateKey": field(owner.mlkem768_private, owner.mlkem768_private_length),
            "mlkem1024PublicKey": field(owner.mlkem1024_public, owner.mlkem1024_public_length),
            "mlkem1024PrivateKey": field(owner.mlkem1024_private, owner.mlkem1024_private_length),
            "hqcPublicKey": field(owner.hqc_public, owner.hqc_public_length),
            "hqcPrivateKey": field(owner.hqc_private, owner.hqc_private_length),
            "envelope": envelope.hex(),
            "aad": aad.decode(),
        },
        "expected": {"plaintext": payload.hex()},
        "failureMode": None,
        "provenance": {
            "source": "monero-c-pq-worktree through the python ffi",
            "sealedBy": "monero_pq_encrypt_quad",
            "note": "the c lane's quad, the vendored liboqs's hqc round-4 shapes (the "
                    "thirty-two-byte secret, the 2241-byte public key); the kotlin lane's "
                    "fixture holds bouncy castle's round-3 beside it -- the format agreement, "
                    "not the crypto agreement, while the vintages differ",
        },
    }
    out = os.path.join(out_dir, "quad-c-fixture.json")
    with open(out, "w") as handle:
        json.dump(fixture, handle, indent=2)
        handle.write("\n")
    print("dumped:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
