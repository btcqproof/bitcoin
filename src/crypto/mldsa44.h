// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_MLDSA44_H
#define BITCOIN_CRYPTO_MLDSA44_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * ML-DSA-44 (NIST FIPS 204, security category 2) signatures.
 *
 * A thin wrapper around the vendored PQClean "clean" implementation in
 * src/crypto/mldsa44/. The vendored code has no source of randomness of its
 * own: key generation takes the 32-byte seed (xi) and signing takes the
 * 32-byte rnd value from the caller, as in FIPS 204's *_internal functions.
 * Verification is deterministic and needs neither.
 */
namespace mldsa44 {

static constexpr size_t PUBKEY_SIZE{1312};
static constexpr size_t SECKEY_SIZE{2560};
static constexpr size_t SIGNATURE_SIZE{2420};
static constexpr size_t SEED_SIZE{32};
static constexpr size_t RND_SIZE{32};
/** FIPS 204 limits the context string to 255 bytes. */
static constexpr size_t MAX_CONTEXT_SIZE{255};

/** Derive a key pair from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal). */
void KeyGen(std::span<const uint8_t, SEED_SIZE> seed,
            std::span<uint8_t, PUBKEY_SIZE> pubkey_out,
            std::span<uint8_t, SECKEY_SIZE> seckey_out);

/**
 * Sign msg under context ctx (FIPS 204 ML-DSA.Sign with caller-supplied rnd).
 * Pass 32 fresh random bytes as rnd for hedged signing, or 32 zero bytes for
 * the deterministic variant. Returns false only if ctx is too long.
 */
bool Sign(std::span<uint8_t, SIGNATURE_SIZE> sig_out,
          std::span<const uint8_t> msg,
          std::span<const uint8_t> ctx,
          std::span<const uint8_t, SECKEY_SIZE> seckey,
          std::span<const uint8_t, RND_SIZE> rnd);

/** Verify sig on msg under context ctx (FIPS 204 ML-DSA.Verify). */
bool Verify(std::span<const uint8_t> sig,
            std::span<const uint8_t> msg,
            std::span<const uint8_t> ctx,
            std::span<const uint8_t> pubkey);

} // namespace mldsa44

#endif // BITCOIN_CRYPTO_MLDSA44_H
