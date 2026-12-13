# the dart runner of the conformance corpus

The same vector files every language of the program holds, consumed through the FFI boundary
to the C ABI of the hybrid envelope — the boundary a dart consumer of the monero libraries
takes.

**The FFI boundary, documented:**

- The key pair travels as a struct of four pointers with their lengths. The C side fills it
  (`monero_pq_generate_keypair`) and the C side frees it (`monero_pq_free_keypair`); the
  dart side holds the pointer, never the memory, past the release.
- The seal and the open answer C-allocated bytes, released through `monero_pq_free_bytes`;
  the binding releases them after the copy, so a caller's leak is impossible through this
  binding, but a direct FFI caller must free.
- The errors: every call answers `MONERO_OK` or `MONERO_ERROR`; the text travels through
  `monero_last_error`. The binding maps every failure to one exception type
  (`MoneroPqException`), so the dart consumer's catch is uniform — one rejection, one
  exception, as the registry's uniform-failure discipline demands.
- The `nullptr` for the empty associated data: the boundary takes a null pointer with length
  zero, not an empty allocation — the C side's contract.

    dart pub get
    dart test

The library path: `MONERO_C_LIBRARY` names the shared library, or the default build path
holds.
