// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <arith_uint256.h>
#include <consensus/params.h>
#include <primitives/block.h>

#include <cstdint>
#include <vector>
#include <string>

class CBlockHeader;
class CBlockIndex;
class uint256;
class arith_uint256;

/**
 * Convert nBits value to target.
 *
 * @param[in] nBits     compact representation of the target
 * @param[in] pow_limit PoW limit (consensus parameter)
 *
 * @return              the proof-of-work target or nullopt if the nBits value
 *                      is invalid (due to overflow or exceeding pow_limit)
 */
std::optional<arith_uint256> DeriveTarget(unsigned int nBits, uint256 pow_limit);

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/**
 * BTCQ: ASERT (aserti3-2d) target for a block, from the anchor target ref_target.
 * time_diff is the time between the anchor block's parent and the previous block, height_diff
 * the number of blocks between the anchor and the previous block. The anchor is the genesis
 * block; its parent's time is taken as the genesis time minus one target spacing.
 * new_target = ref_target * 2^((time_diff - spacing * (height_diff + 1)) / half_life),
 * computed with integer arithmetic, clamped to [1, pow_limit].
 */
arith_uint256 CalculateASERT(const arith_uint256& ref_target, int64_t spacing, int64_t time_diff,
                             int64_t height_diff, const arith_uint256& pow_limit, int64_t half_life);
unsigned int GetNextASERTWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader* pblock, const Consensus::Params&);

/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);

/**
 * BTCQ: maximum serialized size of an AuxPoW (parent coinbase, branches and header). A Bitcoin
 * coinbase is usually under 1 kB. The limit keeps a full "headers" message (2,000 headers)
 * under the 16 MB message limit.
 */
inline constexpr size_t MAX_AUXPOW_SIZE{7'500};
/** BTCQ: extra block weight a merged-mining block template leaves free for the AuxPoW (non-witness data). */
inline constexpr unsigned int AUXPOW_RESERVED_WEIGHT{4 * MAX_AUXPOW_SIZE};
/** BTCQ: merged-mining header that precedes the root hash in the parent coinbase. */
inline constexpr unsigned char MERGED_MINING_HEADER[4]{0xfa, 0xbe, 'm', 'm'};

/** BTCQ: hash up a Merkle branch (Namecoin's CAuxPow::CheckMerkleBranch). */
uint256 CheckMerkleBranch(uint256 hash, const std::vector<uint256>& branch, int index);
/** BTCQ: slot of a chain in a merged-mining Merkle tree of height h. */
int GetExpectedAuxpowIndex(uint32_t nonce, int32_t chain_id, unsigned h);
/** BTCQ: check that auxpow commits to aux_block_hash (not its proof of work). */
bool CheckAuxPow(const CAuxPow& auxpow, const uint256& aux_block_hash, int32_t chain_id, std::string& error);
/**
 * BTCQ: proof of work of a block header: its own hash for a block mined directly, or for a
 * merge-mined block (VERSION_AUXPOW) a valid AuxPoW whose parent header hash meets nBits.
 */
bool CheckBlockProofOfWork(const CBlockHeader& block, const Consensus::Params& params, std::string* reason = nullptr);
bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params&);

/**
 * Return false if the proof-of-work requirement specified by new_nbits at a
 * given height is not possible, given the proof-of-work on the prior block as
 * specified by old_nbits.
 *
 * This function only checks that the new value is within a factor of 4 of the
 * old value for blocks at the difficulty adjustment interval, and otherwise
 * requires the values to be the same.
 *
 * Always returns true on networks where min difficulty blocks are allowed,
 * such as regtest/testnet.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits);

#endif // BITCOIN_POW_H
