// the constant-time comparison of two byte arrays -- the js-specific trap, documented:
// the language's own equality on strings and buffers early-exits at the first differing
// byte, which a timing probe hears as the length of the match. every comparison of secret
// material in this runner goes through here, and any port of the envelope to this platform
// carries the same rule: secret comparisons walk every byte, always.

/**
 * Answers whether the two arrays hold the same bytes, in time that depends only on their
 * lengths. The arrays of different lengths answer false without touching the bytes, which
 * is safe because the length is public in every caller here.
 */
export function constantTimeEquals(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) {
    return false
  }
  let difference = 0
  for (let i = 0; i < left.length; i++) {
    difference |= left[i] ^ right[i]
  }
  return difference === 0
}
