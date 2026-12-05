# ML-DSA-44 (vendored)

This directory holds the ML-DSA-44 signature scheme (NIST FIPS 204, security category 2),
copied from the `clean` (portable C) implementation in [PQClean](https://github.com/PQClean/PQClean):

- Source: `crypto_sign/ml-dsa-44/clean/` and `common/fips202.{c,h}`
- PQClean commit: see `.pqclean-commit`
- Upstream: pq-crystals/dilithium, as packaged by PQClean
- License: public domain (CC0), see `LICENSE`. Keccak/FIPS 202 code: public domain.

Use it through the C++ wrapper in `src/crypto/mldsa44.h`. Do not call these files directly.

## Changes made for BTCQ

The vendored code has **no source of randomness**. The caller supplies all randomness,
following FIPS 204's internal functions:

| Upstream function | BTCQ function | Change |
|---|---|---|
| `crypto_sign_keypair(pk, sk)` | `crypto_sign_keypair_seed(pk, sk, seed)` | The 32-byte seed ξ is an argument instead of coming from `randombytes()`. |
| `crypto_sign_signature_ctx(…, sk)` | `crypto_sign_signature_ctx_rnd(…, sk, rnd)` | The 32-byte `rnd` is an argument instead of coming from `randombytes()`. |
| `crypto_sign_verify_ctx` | unchanged | |
| `crypto_sign_ctx`, `crypto_sign_open_ctx`, `crypto_sign_signature`, `crypto_sign`, `crypto_sign_verify`, `crypto_sign_open` | removed | Not used. |

`randombytes.h` is not included. `api.h` and `sign.h` declare only the three functions above.
No other file is modified.

## Updating

1. Copy the same files from a newer PQClean commit.
2. Apply the changes in the table again.
3. Run `test_bitcoin --run_test=mldsa44_tests`.
