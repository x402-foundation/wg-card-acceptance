# Card `auth-capture` Test Vectors

Machine-readable conformance test vectors and independent verifiers for the x402 `auth-capture` card network binding.

> **WARNING: TEST KEYS ONLY. NEVER USE THESE KEYS OR CARD NUMBERS IN PRODUCTION.**
> All JWK keypairs in this directory include private key parameters so verifiers can decrypt test ciphertexts. All card numbers, cryptograms, CVVs, 3-D Secure values, and merchant identifiers are public test or synthetic placeholder values.

## Target Specification

- **Document:** `specs/schemes/auth-capture/scheme_auth_capture_card.md`
- **PR:** `x402-foundation/x402#4667`
- **Version:** `0.4.0`
- **Commit:** `2d828f12cd71854ffd7f5619ab2351712039f294`

**Schema stability note:** The JWE plaintext schema in `encrypted-card.json` reflects commit `2d828f12cd71854ffd7f5619ab2351712039f294`. Plaintext vectors will need to be updated if the working group adds a `panType` member to distinguish card numbers from network tokens (open review comment on `x402-foundation/x402#4667`).

## Files

| File | Contents | Vectors |
| --- | --- | --- |
| `requirements-hash.json` | RFC 8785 (JCS) canonical JSON and SHA-256 base64url (no padding) `requirementsHash` cases, including the specification example (Section 4.2 L155-L171, Section 6.2 L274), key ordering, omitted optional members, `token-reference`, Unicode UTF-16 key ordering, ES6 number serialization, nested `extra` objects and arrays, and string escaping. Cross-checked with two independent JCS implementations. | 8 |
| `payment-id.json` | Valid and invalid `paymentId` values against the Section 6.1 format rule (`^[A-Za-z0-9_-]{16,128}$`, L222), covering length boundaries, allowed character classes, disallowed punctuation, non-ASCII characters, newlines, and non-string JSON types. | 20 |
| `encrypted-card.json` | Test-only facilitator JWK Set (`RSA-OAEP-256` 2048-bit RSA and `ECDH-ES+A256KW` P-256 EC, `enc: "A256GCM"`), 3 positive decrypt vectors (cryptogram, CVV, and `threeDS` + `programReferences`), and 13 negative vectors covering forbidden headers (`zip`, `jku`, `jwk`, `x5u`), unknown `kid`, `alg` mismatch, wrong `enc`, `exp` bounds, `requirementsHash` mismatch, `paymentId` mismatch, disallowed `proofType`, and tampered GCM authentication tag. | 16 (3 positive, 13 negative) |
| `authorize-checks.json` | Ordered facilitator authorization checks from Section 7.1 (checks 1 through 8, atomic `paymentId` lock, and PSP outcomes), including 7 adjacent-pair double-failure precedence cases proving exact evaluation order. | 34 |
| `lifecycle-checks.json` | Ordered facilitator capture and void checks from Section 7.2 (checks 1 through 5 and pending-authorization void resolution), including 4 adjacent-pair double-failure precedence cases proving exact evaluation order. | 24 |
| `verify.py` | Python verifier using only the Python standard library and `cryptography`. Re-computes JCS canonicalization and SHA-256 hashes, decrypts every JWE, validates facilitator checks 5 and 6, validates `paymentId` rules, and runs reference evaluators for Sections 7.1 and 7.2. Exits non-zero on any mismatch. | All (102) |
| `verify.mjs` | Independent Node.js verifier using `jose` and `canonicalize`. Performs the same full check suite with a second cryptographic and JCS implementation. Exits non-zero on any mismatch. | All (102) |

## Running the Verifiers

### Python (`verify.py`)

Requires Python 3.9+ and pinned `cryptography`:

```sh
pip install cryptography==46.0.4
python3 verify.py
```

### Node.js (`verify.mjs`)

Requires Node.js 22+ and pinned `jose` and `canonicalize`:

```sh
npm install --no-save jose@6.3.1 canonicalize@5.1.0
node verify.mjs
```

If dependencies are installed in a separate directory, pass `NODE_PATH`:

```sh
NODE_PATH=/path/to/node_modules node verify.mjs
```

## License

Licensed under the Apache License, Version 2.0. See the repository root `LICENSE` file.
