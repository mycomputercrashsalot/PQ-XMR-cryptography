# the typescript runner of the conformance corpus

The same vector files every language of the program holds, consumed here: the known-answer
suites parse, the negative vectors hold, the fixtures carry their pinned lengths, and the v3
envelope walks its length-prefixed frame — the pure byte logic of the format, without the
cryptography, which the kotlin, the rust, and the c runners own.

The constant-time comparison utility (`constantTime.ts`) is the platform's documented trap:
the language's own equality on strings and buffers early-exits at the first differing byte,
and a timing probe hears the length of the match. Any port of the envelope to this platform
carries the same rule: secret comparisons walk every byte, always.

    pnpm install
    pnpm test
