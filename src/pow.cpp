// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <crypto/common.h>
#include <hash.h>
#include <primitives/block.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>
#include <util/check.h>

#include <algorithm>
#include <cassert>

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    if (params.asert_half_life > 0 && !params.fPowNoRetargeting) {
        return GetNextASERTWorkRequired(pindexLast, pblock, params);
    }
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

arith_uint256 CalculateASERT(const arith_uint256& ref_target, int64_t spacing, int64_t time_diff,
                             int64_t height_diff, const arith_uint256& pow_limit, int64_t half_life)
{
    // Port of aserti3-2d from Bitcoin Cash Node (MIT licence).
    assert(ref_target > 0 && ref_target <= pow_limit);
    // ref_target * factor (factor < 2^17) must fit in 256 bits. Bitcoin Cash requires 32 leading
    // zero bits; BTCQ testnet's minimum difficulty (as signet's) has 22, which is enough.
    assert((pow_limit >> 239) == 0);
    assert(height_diff >= 0);
    assert(half_life > 0);

    // Clamp the exponent's numerator instead of asserting: a timestamp can be at most 2 hours in
    // the future, so this is never reached on a valid chain, but it keeps the arithmetic safe.
    int64_t numerator{time_diff - spacing * (height_diff + 1)};
    const int64_t limit{(int64_t{1} << (63 - 16)) - 1};
    numerator = std::clamp(numerator, -limit, limit);
    const int64_t exponent{(numerator * 65536) / half_life};

    // 2^x = 2^(integer part) * 2^(fractional part); right shift floors (arithmetic shift, C++20).
    int64_t shifts{exponent >> 16};
    const auto frac{uint16_t(exponent)};
    assert(exponent == (shifts * 65536) + frac);

    // 65536 * 2^frac, with 2^x ~= 1 + 0.695502049x + 0.2262698x^2 + 0.0782318x^3 for 0 <= x < 1
    // (error below 0.013%).
    const uint32_t factor{65536 + uint32_t((195766423245049ull * frac +
                                            971821376ull * frac * frac +
                                            5127ull * frac * frac * frac +
                                            (1ull << 47)) >> 48)};
    // ref_target < 2^239, so this is below 2^256.
    arith_uint256 next_target{ref_target * factor};

    shifts -= 16;
    if (shifts <= 0) {
        next_target >>= -shifts;
    } else {
        const arith_uint256 shifted{next_target << shifts};
        // Overflow: the value would be at least 2^256, far above pow_limit.
        next_target = (shifted >> shifts) != next_target ? pow_limit : shifted;
    }
    if (next_target == 0) {
        next_target = arith_uint256{1};
    } else if (next_target > pow_limit) {
        next_target = pow_limit;
    }
    return next_target;
}

unsigned int GetNextASERTWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader* pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    const arith_uint256 pow_limit{UintToArith256(params.powLimit)};

    // Test networks: a block more than 20 minutes after the previous one may use the minimum
    // difficulty. ASERT works from the anchor, so such blocks do not lower later targets.
    if (params.fPowAllowMinDifficultyBlocks &&
        pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing * 2) {
        return pow_limit.GetCompact();
    }

    const CBlockIndex* anchor{pindexLast->GetAncestor(0)};
    assert(anchor != nullptr);
    arith_uint256 ref_target;
    ref_target.SetCompact(params.asert_anchor_bits ? params.asert_anchor_bits : anchor->nBits);
    // The anchor's parent time is taken as one spacing before the genesis block.
    int64_t time_diff{pindexLast->GetBlockTime() - (anchor->GetBlockTime() - params.nPowTargetSpacing)};
    // Late-block easing: count whole steps between the parent's timestamp and this block's own.
    // A timestamp can be at most 2 hours in the future, which bounds what a miner gains by lying.
    if (params.asert_late_step > 0 && pblock != nullptr) {
        const int64_t late{pblock->GetBlockTime() - pindexLast->GetBlockTime()};
        if (late >= params.asert_late_step) time_diff += (late / params.asert_late_step) * params.asert_late_step;
    }
    const int64_t height_diff{pindexLast->nHeight - anchor->nHeight};
    return CalculateASERT(ref_target, params.nPowTargetSpacing, time_diff, height_diff,
                          pow_limit, params.asert_half_life).GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;
    // BTCQ: with ASERT the target changes at every block, by an amount that depends on block
    // times this check does not see. Headers sync still checks each header's proof of work and
    // the total work, as on the test networks.
    if (params.asert_half_life > 0) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

uint256 CheckMerkleBranch(uint256 hash, const std::vector<uint256>& branch, int index)
{
    if (index == -1) return uint256{};
    for (const uint256& other : branch) {
        hash = (index & 1) ? Hash(other, hash) : Hash(hash, other);
        index >>= 1;
    }
    return hash;
}

int GetExpectedAuxpowIndex(uint32_t nonce, int32_t chain_id, unsigned h)
{
    // Same pseudo-random choice as Namecoin, so a parent block can commit to several chains.
    uint32_t rand{nonce};
    rand = rand * 1103515245 + 12345;
    rand += uint32_t(chain_id);
    rand = rand * 1103515245 + 12345;
    return rand % (uint32_t{1} << h);
}

bool CheckAuxPow(const CAuxPow& auxpow, const uint256& aux_block_hash, int32_t chain_id, std::string& error)
{
    if (!auxpow.coinbaseTx || auxpow.coinbaseTx->vin.empty()) {
        error = "auxpow-no-coinbase";
        return false;
    }
    if (auxpow.nIndex != 0) {
        error = "auxpow-not-coinbase";
        return false;
    }
    if (auxpow.vChainMerkleBranch.size() > 30) {
        error = "auxpow-chain-branch-too-long";
        return false;
    }
    if (auxpow.vMerkleBranch.size() > 30) {
        error = "auxpow-branch-too-long";
        return false;
    }
    // The coinbase must be in the parent block.
    if (CheckMerkleBranch(auxpow.coinbaseTx->GetHash().ToUint256(), auxpow.vMerkleBranch, auxpow.nIndex) != auxpow.parentBlock.hashMerkleRoot) {
        error = "auxpow-bad-merkle-root";
        return false;
    }
    // The merged-mining root (in reversed byte order, as in Namecoin) must be in the coinbase script.
    const uint256 root{CheckMerkleBranch(aux_block_hash, auxpow.vChainMerkleBranch, auxpow.nChainIndex)};
    std::vector<unsigned char> root_bytes(root.begin(), root.end());
    std::reverse(root_bytes.begin(), root_bytes.end());

    const CScript& script{auxpow.coinbaseTx->vin[0].scriptSig};
    const auto header_begin{std::begin(MERGED_MINING_HEADER)}, header_end{std::end(MERGED_MINING_HEADER)};
    const auto pc_head{std::search(script.begin(), script.end(), header_begin, header_end)};
    auto pc{std::search(script.begin(), script.end(), root_bytes.begin(), root_bytes.end())};
    if (pc == script.end()) {
        error = "auxpow-missing-root";
        return false;
    }
    if (pc_head != script.end()) {
        // Only one merged-mining header, right before the root.
        if (std::search(pc_head + 1, script.end(), header_begin, header_end) != script.end()) {
            error = "auxpow-multiple-headers";
            return false;
        }
        if (pc_head + sizeof(MERGED_MINING_HEADER) != pc) {
            error = "auxpow-header-not-before-root";
            return false;
        }
    } else {
        // BTCQ: the legacy format without the header is not accepted. Requiring the header lets
        // CheckBlock refuse any BTCQ block whose coinbase could serve as an AuxPoW parent.
        error = "auxpow-missing-header";
        return false;
    }
    pc += root_bytes.size();
    if (script.end() - pc < 8) {
        error = "auxpow-missing-size-nonce";
        return false;
    }
    const uint32_t size{ReadLE32(&*pc)};
    const unsigned merkle_height{unsigned(auxpow.vChainMerkleBranch.size())};
    if (size != (uint32_t{1} << merkle_height)) {
        error = "auxpow-bad-tree-size";
        return false;
    }
    const uint32_t nonce{ReadLE32(&*(pc + 4))};
    if (auxpow.nChainIndex != GetExpectedAuxpowIndex(nonce, chain_id, merkle_height)) {
        error = "auxpow-wrong-chain-index";
        return false;
    }
    return true;
}

bool CheckBlockProofOfWork(const CBlockHeader& block, const Consensus::Params& params, std::string* reason)
{
    const auto fail{[&](const char* r) { if (reason) *reason = r; return false; }};
    if (!block.IsAuxpow()) {
        if (block.auxpow) return fail("auxpow-without-flag");
        if (!CheckProofOfWork(block.GetHash(), block.nBits, params)) return fail("high-hash");
        return true;
    }
    if (!block.auxpow) return fail("auxpow-missing");
    if (GetSerializeSize(*block.auxpow) > MAX_AUXPOW_SIZE) return fail("auxpow-too-large");
    std::string error;
    if (!CheckAuxPow(*block.auxpow, block.GetHash(), params.auxpow_chain_id, error)) {
        if (reason) *reason = error;
        return false;
    }
    if (!CheckProofOfWork(block.auxpow->parentBlock.GetHash(), block.nBits, params)) return fail("high-hash");
    return true;
}
