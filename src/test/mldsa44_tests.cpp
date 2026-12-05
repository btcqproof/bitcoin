// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/hex_base.h>
#include <crypto/mldsa44.h>
#include <crypto/sha256.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>
#include <vector>

namespace {

std::string Sha256Hex(std::span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> out;
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return HexStr(out);
}

struct MLDSAVector {
    std::string seed, msg, ctx, rnd;
    std::string pk_sha256, sk_sha256, sig_sha256;
};

// Generated with dilithium-py 1.5.1 (an independent, pure-Python ML-DSA
// implementation that is itself checked against the NIST ACVP vectors):
//   pk, sk = ML_DSA_44._keygen_internal(seed)
//   sig = ML_DSA_44._sign_internal(sk, b"\x00" + bytes([len(ctx)]) + ctx + msg, rnd)
// The full keys and signatures are compared through their SHA256 hashes.
const std::vector<MLDSAVector> VECTORS{
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "42544351207465737420766563746f72", "", "0000000000000000000000000000000000000000000000000000000000000000",
     "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46", "04bf6b9f579166a627961dfc5c3bf9717df868db88863856356c4668c8b56b0b", "347d05820fd1e988f6da79d1d2633f3eec5decc56e0b5ae5c894ae2dd89e2b5f"},
    {"af30d2206bd37180e1b8482943fa95a090ede43c6c32d12c00a0cb61e8b1e432", "b9b74d5852010cc4bf1010500ae6a97eca7868c9779d50c60fb4ae568b01ea38", "425443512f50324d4c4453412f7630", "4242424242424242424242424242424242424242424242424242424242424242",
     "e1238cd5da1029c229539b440fb3f3ba218be8eeac25928affa68e81da613c44", "fe48def8cfdccd693b6c083ee1a82b7f1124e243b8328d958ea9b848a816a0da", "5b95456b046ced8752fdc1f1887665429342c0dc91b26782ad9a40cc385dbf47"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "", "787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
     "62c4f1b3164db7fa896a3343e900eb3e13c9f76de122020feba37ee063d49ef0", "6433074c5ffc9e0f2b1d68bb3fda84e439da0a2d93f508a101e9b44835f0b22c", "92c837b3fe5f4f53ff92f481cec63363fa9e6f44489feefd863d82265ba43d17"},
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mldsa44_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa44_known_answers)
{
    for (const MLDSAVector& v : VECTORS) {
        const auto seed{ParseHex(v.seed)};
        const auto msg{ParseHex(v.msg)};
        const auto ctx{ParseHex(v.ctx)};
        const auto rnd{ParseHex(v.rnd)};
        BOOST_REQUIRE_EQUAL(seed.size(), mldsa44::SEED_SIZE);
        BOOST_REQUIRE_EQUAL(rnd.size(), mldsa44::RND_SIZE);

        std::array<uint8_t, mldsa44::PUBKEY_SIZE> pk;
        std::array<uint8_t, mldsa44::SECKEY_SIZE> sk;
        std::array<uint8_t, mldsa44::SIGNATURE_SIZE> sig;
        mldsa44::KeyGen(std::span<const uint8_t, mldsa44::SEED_SIZE>{seed.data(), mldsa44::SEED_SIZE}, pk, sk);
        BOOST_CHECK_EQUAL(Sha256Hex(pk), v.pk_sha256);
        BOOST_CHECK_EQUAL(Sha256Hex(sk), v.sk_sha256);

        BOOST_REQUIRE(mldsa44::Sign(sig, msg, ctx, sk, std::span<const uint8_t, mldsa44::RND_SIZE>{rnd.data(), mldsa44::RND_SIZE}));
        BOOST_CHECK_EQUAL(Sha256Hex(sig), v.sig_sha256);
        BOOST_CHECK(mldsa44::Verify(sig, msg, ctx, pk));
    }
}

BOOST_AUTO_TEST_CASE(mldsa44_rejects_tampering)
{
    std::array<uint8_t, mldsa44::SEED_SIZE> seed;
    std::array<uint8_t, mldsa44::RND_SIZE> rnd;
    for (auto& b : seed) b = m_rng.randbits(8);
    for (auto& b : rnd) b = m_rng.randbits(8);
    std::array<uint8_t, mldsa44::PUBKEY_SIZE> pk;
    std::array<uint8_t, mldsa44::SECKEY_SIZE> sk;
    std::array<uint8_t, mldsa44::SIGNATURE_SIZE> sig;
    mldsa44::KeyGen(seed, pk, sk);

    const std::vector<uint8_t> msg{m_rng.randbytes(32)};
    const std::vector<uint8_t> ctx{'B', 'T', 'C', 'Q'};
    BOOST_REQUIRE(mldsa44::Sign(sig, msg, ctx, sk, rnd));
    BOOST_CHECK(mldsa44::Verify(sig, msg, ctx, pk));

    // Wrong message, wrong context, no context.
    std::vector<uint8_t> msg2{msg};
    msg2[0] ^= 1;
    BOOST_CHECK(!mldsa44::Verify(sig, msg2, ctx, pk));
    BOOST_CHECK(!mldsa44::Verify(sig, msg, std::vector<uint8_t>{'B', 'T', 'C'}, pk));
    BOOST_CHECK(!mldsa44::Verify(sig, msg, {}, pk));

    // Any flipped bit in the signature or the public key.
    for (int i = 0; i < 32; ++i) {
        auto sig2{sig};
        sig2[m_rng.randrange(sig2.size())] ^= uint8_t(1 << m_rng.randrange(8));
        BOOST_CHECK(!mldsa44::Verify(sig2, msg, ctx, pk));
        auto pk2{pk};
        pk2[m_rng.randrange(pk2.size())] ^= uint8_t(1 << m_rng.randrange(8));
        BOOST_CHECK(!mldsa44::Verify(sig, msg, ctx, pk2));
    }

    // Wrong sizes are rejected, not read out of bounds.
    BOOST_CHECK(!mldsa44::Verify(std::span{sig}.first(mldsa44::SIGNATURE_SIZE - 1), msg, ctx, pk));
    BOOST_CHECK(!mldsa44::Verify(sig, msg, ctx, std::span{pk}.first(mldsa44::PUBKEY_SIZE - 1)));
    const std::vector<uint8_t> long_ctx(mldsa44::MAX_CONTEXT_SIZE + 1, 0);
    BOOST_CHECK(!mldsa44::Sign(sig, msg, long_ctx, sk, rnd));
    BOOST_CHECK(!mldsa44::Verify(sig, msg, long_ctx, pk));
}

BOOST_AUTO_TEST_SUITE_END()
