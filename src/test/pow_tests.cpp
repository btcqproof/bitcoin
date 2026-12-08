// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <test/util/random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1261130161; // Block #30240
    CBlockIndex pindexLast;
    pindexLast.nHeight = 32255;
    pindexLast.nTime = 1262152739;  // Block #32255
    pindexLast.nBits = 0x1d00ffff;

    // Here (and below): expected_nbits is calculated in
    // CalculateNextWorkRequired(); redoing the calculation here would be just
    // reimplementing the same code that is written in pow.cpp. Rather than
    // copy that code, we just hardcode the expected result.
    unsigned int expected_nbits = 0x1d00d86aU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1231006505; // Block #0
    CBlockIndex pindexLast;
    pindexLast.nHeight = 2015;
    pindexLast.nTime = 1233061996;  // Block #2015
    pindexLast.nBits = 0x1d00ffff;
    unsigned int expected_nbits = 0x1d00ffffU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1279008237; // Block #66528
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;  // Block #68543
    pindexLast.nBits = 0x1c05a3f4;
    unsigned int expected_nbits = 0x1c0168fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that reducing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits-1;
    // BTCQ: mainnet uses ASERT, which permits a change at every block; check Bitcoin's rule.
    Consensus::Params legacy{chainParams->GetConsensus()};
    legacy.asert_half_life = 0;
    BOOST_CHECK(!PermittedDifficultyTransition(legacy, pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1263163443; // NOTE: Not an actual block time
    CBlockIndex pindexLast;
    pindexLast.nHeight = 46367;
    pindexLast.nTime = 1269211443;  // Block #46367
    pindexLast.nBits = 0x1c387f6f;
    unsigned int expected_nbits = 0x1d00e1fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that increasing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits+1;
    // BTCQ: mainnet uses ASERT, which permits a change at every block; check Bitcoin's rule.
    Consensus::Params legacy{chainParams->GetConsensus()};
    legacy.asert_half_life = 0;
    BOOST_CHECK(!PermittedDifficultyTransition(legacy, pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

/* BTCQ: ASERT (aserti3-2d) */
BOOST_AUTO_TEST_CASE(asert_calculation)
{
    const int64_t spacing{600};
    const int64_t half_life{24 * 60 * 60};
    const arith_uint256 pow_limit{UintToArith256(uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};
    arith_uint256 ref;
    ref.SetCompact(0x1c0ffff0);
    // Within 0.013% of the exact value.
    const auto close_to = [](const arith_uint256& got, const arith_uint256& want) {
        const arith_uint256 diff{got > want ? got - want : want - got};
        return diff * 10000 <= want * 2;
    };
    // On schedule: block n+1 comes (n+1) spacings after the anchor's parent.
    BOOST_CHECK(CalculateASERT(ref, spacing, spacing * 101, 100, pow_limit, half_life) == ref);
    // One half-life behind schedule: target doubles (difficulty halves).
    BOOST_CHECK(close_to(CalculateASERT(ref, spacing, spacing * 101 + half_life, 100, pow_limit, half_life), ref * 2));
    // One half-life ahead: target halves.
    BOOST_CHECK(close_to(CalculateASERT(ref, spacing, spacing * 101 - half_life, 100, pow_limit, half_life), ref >> 1));
    // Half a half-life behind: target times sqrt(2).
    BOOST_CHECK(close_to(CalculateASERT(ref, spacing, spacing * 101 + half_life / 2, 100, pow_limit, half_life), ref * 1414214 / 1000000));
    // Ten half-lives behind: clamped to the proof-of-work limit.
    BOOST_CHECK(CalculateASERT(ref, spacing, spacing * 101 + 10 * half_life, 100, pow_limit, half_life) == pow_limit);
    // Far ahead: never zero.
    BOOST_CHECK(CalculateASERT(ref, spacing, -1000 * half_life, 100, pow_limit, half_life) == arith_uint256{1});
    // Absurd time differences are clamped instead of overflowing.
    BOOST_CHECK(CalculateASERT(ref, spacing, std::numeric_limits<int64_t>::max() / 2, 100, pow_limit, half_life) == pow_limit);
    // Monotonic in time.
    arith_uint256 prev{0};
    for (int64_t t = -3 * half_life; t <= 3 * half_life; t += half_life / 7) {
        const arith_uint256 next{CalculateASERT(ref, spacing, spacing * 11 + t, 10, pow_limit, half_life)};
        BOOST_CHECK(next >= prev);
        prev = next;
    }
}

BOOST_AUTO_TEST_CASE(asert_chain)
{
    // Mainnet: every block target comes from the anchor target, set apart from the genesis block's.
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const Consensus::Params& params{chainParams->GetConsensus()};
    BOOST_REQUIRE(params.asert_half_life > 0);
    BOOST_REQUIRE(params.asert_anchor_bits != 0);
    BOOST_REQUIRE(params.asert_late_step > 0);
    std::vector<CBlockIndex> blocks(300);
    for (size_t i = 0; i < blocks.size(); i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1765000000 + i * 600;  // exactly on schedule
        CBlockHeader header;
        header.nTime = blocks[i].nTime;
        blocks[i].nBits = i ? GetNextWorkRequired(&blocks[i - 1], &header, params) : 0x1d00ffff;
        blocks[i].BuildSkip();
    }
    // On schedule the target stays at the anchor's, not at the genesis block's minimum difficulty.
    BOOST_CHECK_EQUAL(blocks.back().nBits, params.asert_anchor_bits);
    arith_uint256 anchor;
    anchor.SetCompact(params.asert_anchor_bits);
    const auto close_to{[](uint32_t bits, const arith_uint256& want) {
        arith_uint256 got;
        got.SetCompact(bits);
        return got >= want * 9990 / 10000 && got <= want * 10010 / 10000;
    }};
    CBlockHeader next;

    // Late-block easing: a block less than one step after its parent gets the plain ASERT target;
    // each whole step of lateness counts as if the parent had been that much later.
    const int64_t step{params.asert_late_step};
    const int64_t parent_time{blocks.back().GetBlockTime()};
    next.nTime = parent_time + 600;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks.back(), &next, params), params.asert_anchor_bits);
    next.nTime = parent_time + step - 1;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks.back(), &next, params), params.asert_anchor_bits);
    // One step equals a sixth of the half-life on mainnet (2^(1/6) ~= 1.122462).
    BOOST_REQUIRE_EQUAL(params.asert_half_life, 6 * step);
    next.nTime = parent_time + step;
    BOOST_CHECK(close_to(GetNextWorkRequired(&blocks.back(), &next, params), anchor * 1122462 / 1000000));
    next.nTime = parent_time + 2 * step - 1;
    BOOST_CHECK(close_to(GetNextWorkRequired(&blocks.back(), &next, params), anchor * 1122462 / 1000000));
    // Six steps (one half-life) late: twice as easy.
    next.nTime = parent_time + 6 * step + 59;
    BOOST_CHECK(close_to(GetNextWorkRequired(&blocks.back(), &next, params), anchor * 2));
    // Easing does not carry over: the following block is judged from the late block's own time.
    // A parent a full half-life behind schedule, then a prompt child: plain ASERT gives 2x easier.
    blocks.back().nTime += params.asert_half_life;
    next.nTime = blocks.back().nTime + 600;
    BOOST_CHECK(close_to(GetNextWorkRequired(&blocks.back(), &next, params), anchor * 2));
    // Without a header (nothing to measure lateness from) the plain target is used.
    BOOST_CHECK(close_to(GetNextWorkRequired(&blocks.back(), nullptr, params), anchor * 2));
    // Any transition is permitted for headers sync.
    BOOST_CHECK(PermittedDifficultyTransition(params, 301, params.asert_anchor_bits, 0x1d00ffff));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p2 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p3 = &blocks[m_rng.randrange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg);
    BOOST_CHECK(pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    // check max target * 4*nPowTargetTimespan doesn't overflow -- see pow.cpp:CalculateNextWorkRequired()
    if (!consensus.fPowNoRetargeting) {
        arith_uint256 targ_max{UintToArith256(uint256{"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};
        targ_max /= consensus.nPowTargetTimespan*4;
        BOOST_CHECK(UintToArith256(consensus.powLimit) < targ_max);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET4_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET4);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::SIGNET);
}

BOOST_AUTO_TEST_SUITE_END()
