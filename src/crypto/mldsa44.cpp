// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mldsa44.h>

extern "C" {
#include <crypto/mldsa44/api.h>
}

static_assert(mldsa44::PUBKEY_SIZE == PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
static_assert(mldsa44::SECKEY_SIZE == PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES);
static_assert(mldsa44::SIGNATURE_SIZE == PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES);

namespace mldsa44 {

void KeyGen(std::span<const uint8_t, SEED_SIZE> seed,
            std::span<uint8_t, PUBKEY_SIZE> pubkey_out,
            std::span<uint8_t, SECKEY_SIZE> seckey_out)
{
    PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair_seed(pubkey_out.data(), seckey_out.data(), seed.data());
}

bool Sign(std::span<uint8_t, SIGNATURE_SIZE> sig_out,
          std::span<const uint8_t> msg,
          std::span<const uint8_t> ctx,
          std::span<const uint8_t, SECKEY_SIZE> seckey,
          std::span<const uint8_t, RND_SIZE> rnd)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    size_t siglen{0};
    const int ret = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx_rnd(
        sig_out.data(), &siglen, msg.data(), msg.size(), ctx.data(), ctx.size(), seckey.data(), rnd.data());
    return ret == 0 && siglen == SIGNATURE_SIZE;
}

bool Verify(std::span<const uint8_t> sig,
            std::span<const uint8_t> msg,
            std::span<const uint8_t> ctx,
            std::span<const uint8_t> pubkey)
{
    if (sig.size() != SIGNATURE_SIZE || pubkey.size() != PUBKEY_SIZE || ctx.size() > MAX_CONTEXT_SIZE) return false;
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx(
        sig.data(), sig.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), pubkey.data()) == 0;
}

} // namespace mldsa44
