// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/hex_base.h>
#include <crypto/mldsa65.h>
#include <crypto/sha256.h>
#include <test/data/mldsa65_nist.json.h>
#include <test/util/json.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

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
//   pk, sk = ML_DSA_65._keygen_internal(seed)
//   sig = ML_DSA_65._sign_internal(sk, b"\x00" + bytes([len(ctx)]) + ctx + msg, rnd)
// The full keys and signatures are compared through their SHA256 hashes.
const std::vector<MLDSAVector> VECTORS{
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "42544351207465737420766563746f72", "", "0000000000000000000000000000000000000000000000000000000000000000",
     "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9", "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063", "35f98902bfa7e2bf41199d189f5fc440a3b6308e1e2eb47cef415386d2659c1d"},
    {"af30d2206bd37180e1b8482943fa95a090ede43c6c32d12c00a0cb61e8b1e432", "b9b74d5852010cc4bf1010500ae6a97eca7868c9779d50c60fb4ae568b01ea38", "425443512f50324d4c4453412f7630", "4242424242424242424242424242424242424242424242424242424242424242",
     "5d590c33de93f581619cb01dceae13be1df2079e1b27c221d8165d716d7efead", "6404874f0f80d76c8bc772a4ab2d21803a33bbebfd3b934fd274a2d7f7f7b8ee", "f0cab9d6b5bb05a87a250a43df6ef28e5c5e960ddf2542381f8a8fdaef4ad835"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "", "787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
     "accc50ec0bce614855e62e04741f54367add7a6ec074db7369f7484e6067e224", "11681dc1c20ee8ab3198e19858b1498c25f49c301d9c2f2256b8db4c1ef0dcae", "c8138a490d9df6f251b44ef5485f42839bddb11ac87e16aeff2d1a70ff2954d4"},
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mldsa65_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa65_known_answers)
{
    for (const MLDSAVector& v : VECTORS) {
        const auto seed{ParseHex(v.seed)};
        const auto msg{ParseHex(v.msg)};
        const auto ctx{ParseHex(v.ctx)};
        const auto rnd{ParseHex(v.rnd)};
        BOOST_REQUIRE_EQUAL(seed.size(), mldsa65::SEED_SIZE);
        BOOST_REQUIRE_EQUAL(rnd.size(), mldsa65::RND_SIZE);

        std::array<uint8_t, mldsa65::PUBKEY_SIZE> pk;
        std::array<uint8_t, mldsa65::SECKEY_SIZE> sk;
        std::array<uint8_t, mldsa65::SIGNATURE_SIZE> sig;
        mldsa65::KeyGen(std::span<const uint8_t, mldsa65::SEED_SIZE>{seed.data(), mldsa65::SEED_SIZE}, pk, sk);
        BOOST_CHECK_EQUAL(Sha256Hex(pk), v.pk_sha256);
        BOOST_CHECK_EQUAL(Sha256Hex(sk), v.sk_sha256);

        BOOST_REQUIRE(mldsa65::Sign(sig, msg, ctx, sk, std::span<const uint8_t, mldsa65::RND_SIZE>{rnd.data(), mldsa65::RND_SIZE}));
        BOOST_CHECK_EQUAL(Sha256Hex(sig), v.sig_sha256);
        BOOST_CHECK(mldsa65::Verify(sig, msg, ctx, pk));
    }
}

BOOST_AUTO_TEST_CASE(mldsa65_rejects_tampering)
{
    std::array<uint8_t, mldsa65::SEED_SIZE> seed;
    std::array<uint8_t, mldsa65::RND_SIZE> rnd;
    for (auto& b : seed) b = m_rng.randbits(8);
    for (auto& b : rnd) b = m_rng.randbits(8);
    std::array<uint8_t, mldsa65::PUBKEY_SIZE> pk;
    std::array<uint8_t, mldsa65::SECKEY_SIZE> sk;
    std::array<uint8_t, mldsa65::SIGNATURE_SIZE> sig;
    mldsa65::KeyGen(seed, pk, sk);

    const std::vector<uint8_t> msg{m_rng.randbytes(32)};
    const std::vector<uint8_t> ctx{'B', 'T', 'C', 'Q'};
    BOOST_REQUIRE(mldsa65::Sign(sig, msg, ctx, sk, rnd));
    BOOST_CHECK(mldsa65::Verify(sig, msg, ctx, pk));

    // Wrong message, wrong context, no context.
    std::vector<uint8_t> msg2{msg};
    msg2[0] ^= 1;
    BOOST_CHECK(!mldsa65::Verify(sig, msg2, ctx, pk));
    BOOST_CHECK(!mldsa65::Verify(sig, msg, std::vector<uint8_t>{'B', 'T', 'C'}, pk));
    BOOST_CHECK(!mldsa65::Verify(sig, msg, {}, pk));

    // Any flipped bit in the signature or the public key.
    for (int i = 0; i < 32; ++i) {
        auto sig2{sig};
        sig2[m_rng.randrange(sig2.size())] ^= uint8_t(1 << m_rng.randrange(8));
        BOOST_CHECK(!mldsa65::Verify(sig2, msg, ctx, pk));
        auto pk2{pk};
        pk2[m_rng.randrange(pk2.size())] ^= uint8_t(1 << m_rng.randrange(8));
        BOOST_CHECK(!mldsa65::Verify(sig, msg, ctx, pk2));
    }

    // Wrong sizes are rejected, not read out of bounds.
    BOOST_CHECK(!mldsa65::Verify(std::span{sig}.first(mldsa65::SIGNATURE_SIZE - 1), msg, ctx, pk));
    BOOST_CHECK(!mldsa65::Verify(sig, msg, ctx, std::span{pk}.first(mldsa65::PUBKEY_SIZE - 1)));
    const std::vector<uint8_t> long_ctx(mldsa65::MAX_CONTEXT_SIZE + 1, 0);
    BOOST_CHECK(!mldsa65::Sign(sig, msg, long_ctx, sk, rnd));
    BOOST_CHECK(!mldsa65::Verify(sig, msg, long_ctx, pk));
}

BOOST_AUTO_TEST_CASE(nist_acvp_vectors)
{
    // NIST ACVP vectors for ML-DSA-65 (src/test/data/mldsa65_nist.json): key generation from a seed,
    // signing with the external "pure" interface (deterministic and hedged), and verification of
    // valid and corrupted signatures.
    const UniValue vectors{read_json(json_tests::mldsa65_nist)};
    BOOST_REQUIRE(vectors.isArray() && vectors.size() == 1);
    const UniValue& v{vectors[0]};

    const UniValue& keygen{v["keygen"]};
    BOOST_REQUIRE_EQUAL(keygen.size(), 25U);
    for (const UniValue& t : keygen.getValues()) {
        const auto seed{ParseHex(t[0].get_str())};
        BOOST_REQUIRE_EQUAL(seed.size(), mldsa65::SEED_SIZE);
        std::array<uint8_t, mldsa65::PUBKEY_SIZE> pk;
        std::array<uint8_t, mldsa65::SECKEY_SIZE> sk;
        mldsa65::KeyGen(std::span<const uint8_t, mldsa65::SEED_SIZE>{seed.data(), mldsa65::SEED_SIZE}, pk, sk);
        BOOST_CHECK_EQUAL(Sha256Hex(pk), t[1].get_str());
        BOOST_CHECK_EQUAL(Sha256Hex(sk), t[2].get_str());
    }

    const UniValue& siggen{v["siggen"]};
    BOOST_REQUIRE_EQUAL(siggen.size(), 16U);
    for (const UniValue& t : siggen.getValues()) {
        const auto sk{ParseHex(t[0].get_str())};
        const auto msg{ParseHex(t[1].get_str())};
        const auto ctx{ParseHex(t[2].get_str())};
        const auto rnd{ParseHex(t[3].get_str())};
        BOOST_REQUIRE_EQUAL(sk.size(), mldsa65::SECKEY_SIZE);
        BOOST_REQUIRE_EQUAL(rnd.size(), mldsa65::RND_SIZE);
        std::array<uint8_t, mldsa65::SIGNATURE_SIZE> sig;
        BOOST_REQUIRE(mldsa65::Sign(sig, msg, ctx,
                                    std::span<const uint8_t, mldsa65::SECKEY_SIZE>{sk.data(), mldsa65::SECKEY_SIZE},
                                    std::span<const uint8_t, mldsa65::RND_SIZE>{rnd.data(), mldsa65::RND_SIZE}));
        BOOST_CHECK_EQUAL(Sha256Hex(sig), t[4].get_str());
    }

    const UniValue& sigver{v["sigver"]};
    BOOST_REQUIRE_EQUAL(sigver.size(), 15U);
    int valid{0};
    for (const UniValue& t : sigver.getValues()) {
        const auto pk{ParseHex(t[0].get_str())};
        const auto msg{ParseHex(t[1].get_str())};
        const auto ctx{ParseHex(t[2].get_str())};
        const auto sig{ParseHex(t[3].get_str())};
        const bool expected{t[4].get_bool()};
        BOOST_CHECK_MESSAGE(mldsa65::Verify(sig, msg, ctx, pk) == expected, t[5].get_str());
        valid += expected;
    }
    BOOST_CHECK_EQUAL(valid, 3);
}

BOOST_AUTO_TEST_SUITE_END()
