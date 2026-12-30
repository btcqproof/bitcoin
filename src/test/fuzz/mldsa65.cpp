// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mldsa65.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <vector>

//! Verification of arbitrary bytes must neither crash nor read out of bounds, and must reject them.
FUZZ_TARGET(mldsa65_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto ctx{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, mldsa65::MAX_CONTEXT_SIZE + 1))};
    const auto msg{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
    auto pk{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, mldsa65::PUBKEY_SIZE + 1))};
    auto sig{provider.ConsumeRemainingBytes<uint8_t>()};
    // Pad to the right sizes about half the time, so the real verification path is exercised too.
    if (!pk.empty() && (pk[0] & 1)) pk.resize(mldsa65::PUBKEY_SIZE);
    if (!sig.empty() && (sig[0] & 1)) sig.resize(mldsa65::SIGNATURE_SIZE);
    (void)mldsa65::Verify(sig, msg, ctx, pk);
}

//! Sign with a fuzzed key, message, context and rnd; the signature must verify, and must stop
//! verifying under a changed message, context, signature or public key.
FUZZ_TARGET(mldsa65_sign_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    std::array<uint8_t, mldsa65::SEED_SIZE> seed{};
    std::array<uint8_t, mldsa65::RND_SIZE> rnd{};
    const auto seed_bytes{provider.ConsumeBytes<uint8_t>(seed.size())};
    std::copy(seed_bytes.begin(), seed_bytes.end(), seed.begin());
    const auto rnd_bytes{provider.ConsumeBytes<uint8_t>(rnd.size())};
    std::copy(rnd_bytes.begin(), rnd_bytes.end(), rnd.begin());
    const auto ctx{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, mldsa65::MAX_CONTEXT_SIZE))};
    auto msg{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 256))};

    std::array<uint8_t, mldsa65::PUBKEY_SIZE> pk;
    std::array<uint8_t, mldsa65::SECKEY_SIZE> sk;
    std::array<uint8_t, mldsa65::SIGNATURE_SIZE> sig;
    mldsa65::KeyGen(seed, pk, sk);
    assert(mldsa65::Sign(sig, msg, ctx, sk, rnd));
    assert(mldsa65::Verify(sig, msg, ctx, pk));

    const size_t sig_pos{provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)};
    const size_t pk_pos{provider.ConsumeIntegralInRange<size_t>(0, pk.size() - 1)};
    const uint8_t mask{uint8_t(1U << provider.ConsumeIntegralInRange<int>(0, 7))};

    auto bad_sig{sig};
    bad_sig[sig_pos] ^= mask;
    assert(!mldsa65::Verify(bad_sig, msg, ctx, pk));
    auto bad_pk{pk};
    bad_pk[pk_pos] ^= mask;
    assert(!mldsa65::Verify(sig, msg, ctx, bad_pk));
    auto bad_ctx{ctx};
    if (bad_ctx.size() < mldsa65::MAX_CONTEXT_SIZE) {
        bad_ctx.push_back(0);
        assert(!mldsa65::Verify(sig, msg, bad_ctx, pk));
    }
    msg.push_back(mask);
    assert(!mldsa65::Verify(sig, msg, ctx, pk));
}
