// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_H
#define BITCOIN_PRIMITIVES_BLOCK_H

#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <util/time.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

/**
 * BTCQ: an 80-byte block header without merged-mining data. Used for the parent
 * (for example Bitcoin) block of a merge-mined BTCQ block.
 */
class CPureBlockHeader
{
public:
    int32_t nVersion{0};
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    uint32_t nTime{0};
    uint32_t nBits{0};
    uint32_t nNonce{0};

    SERIALIZE_METHODS(CPureBlockHeader, obj) { READWRITE(obj.nVersion, obj.hashPrevBlock, obj.hashMerkleRoot, obj.nTime, obj.nBits, obj.nNonce); }

    uint256 GetHash() const;
};

/**
 * BTCQ: merged-mining proof (AuxPoW), in the format Namecoin uses, so that existing
 * merged-mining software works unchanged. It proves that a parent block whose header
 * hash meets the BTCQ target commits, in its coinbase, to the hash of the BTCQ block.
 * See doc/btcq/merged-mining.md.
 */
class CAuxPow
{
public:
    /** Coinbase transaction of the parent block (serialized without witness). */
    CTransactionRef coinbaseTx;
    /** Unused, kept for compatibility with the Namecoin format (CMerkleTx). */
    uint256 hashBlock;
    /** Merkle branch from the parent coinbase txid to the parent block's Merkle root. */
    std::vector<uint256> vMerkleBranch;
    /** Index of the coinbase in the parent block: must be 0. */
    int32_t nIndex{0};
    /** Merkle branch from the BTCQ block hash to the merged-mining root in the coinbase. */
    std::vector<uint256> vChainMerkleBranch;
    /** Position of the BTCQ block hash in the merged-mining Merkle tree. */
    int32_t nChainIndex{0};
    /** Header of the parent block. */
    CPureBlockHeader parentBlock;

    SERIALIZE_METHODS(CAuxPow, obj)
    {
        READWRITE(TX_NO_WITNESS(obj.coinbaseTx), obj.hashBlock, obj.vMerkleBranch, obj.nIndex,
                  obj.vChainMerkleBranch, obj.nChainIndex, obj.parentBlock);
    }
};

/** Nodes collect new transactions into a block, hash them into a hash tree,
 * and scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements.  When they solve the proof-of-work, they broadcast the block
 * to everyone and the block is added to the block chain.  The first transaction
 * in the block is a special one that creates a new coin owned by the creator
 * of the block.
 */
class CBlockHeader
{
public:
    /** BTCQ: nVersion bit that marks a merge-mined block, followed by its AuxPoW (as Namecoin). */
    static constexpr int32_t VERSION_AUXPOW{1 << 8};

    // header
    int32_t nVersion;
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    uint32_t nTime;
    uint32_t nBits;
    uint32_t nNonce;

    CBlockHeader()
    {
        SetNull();
    }

    /** BTCQ: merged-mining proof, present if and only if nVersion has VERSION_AUXPOW. Not part of the block hash. */
    std::shared_ptr<CAuxPow> auxpow;

    SERIALIZE_METHODS(CBlockHeader, obj)
    {
        READWRITE(obj.nVersion, obj.hashPrevBlock, obj.hashMerkleRoot, obj.nTime, obj.nBits, obj.nNonce);
        if (obj.nVersion & VERSION_AUXPOW) {
            SER_READ(obj, obj.auxpow = std::make_shared<CAuxPow>());
            if (!obj.auxpow) throw std::ios_base::failure("AuxPoW flag set without AuxPoW data"); // also when writing
            READWRITE(*obj.auxpow);
        } else {
            SER_READ(obj, obj.auxpow.reset());
        }
    }

    void SetNull()
    {
        nVersion = 0;
        hashPrevBlock.SetNull();
        hashMerkleRoot.SetNull();
        nTime = 0;
        nBits = 0;
        nNonce = 0;
        auxpow.reset();
    }

    bool IsAuxpow() const { return nVersion & VERSION_AUXPOW; }

    /** BTCQ: set or clear the merged-mining proof and the version bit together. */
    void SetAuxpow(std::shared_ptr<CAuxPow> apow)
    {
        auxpow = std::move(apow);
        if (auxpow) {
            nVersion |= VERSION_AUXPOW;
        } else {
            nVersion &= ~VERSION_AUXPOW;
        }
    }

    bool IsNull() const
    {
        return (nBits == 0);
    }

    uint256 GetHash() const;

    NodeSeconds Time() const
    {
        return NodeSeconds{std::chrono::seconds{nTime}};
    }

    int64_t GetBlockTime() const
    {
        return (int64_t)nTime;
    }
};


class CBlock : public CBlockHeader
{
public:
    // network and disk
    std::vector<CTransactionRef> vtx;

    // Memory-only flags for caching expensive checks
    mutable bool fChecked;                            // CheckBlock()
    mutable bool m_checked_witness_commitment{false}; // CheckWitnessCommitment()
    mutable bool m_checked_merkle_root{false};        // CheckMerkleRoot()

    CBlock()
    {
        SetNull();
    }

    CBlock(const CBlockHeader &header)
    {
        SetNull();
        *(static_cast<CBlockHeader*>(this)) = header;
    }

    SERIALIZE_METHODS(CBlock, obj)
    {
        READWRITE(AsBase<CBlockHeader>(obj), obj.vtx);
    }

    void SetNull()
    {
        CBlockHeader::SetNull();
        vtx.clear();
        fChecked = false;
        m_checked_witness_commitment = false;
        m_checked_merkle_root = false;
    }

    std::string ToString() const;
};

/** Describes a place in the block chain to another node such that if the
 * other node doesn't have the same branch, it can find a recent common trunk.
 * The further back it is, the further before the fork it may be.
 */
struct CBlockLocator
{
    /** Historically CBlockLocator's version field has been written to network
     * streams as the negotiated protocol version and to disk streams as the
     * client version, but the value has never been used.
     *
     * Hard-code to the highest protocol version ever written to a network stream.
     * SerParams can be used if the field requires any meaning in the future,
     **/
    static constexpr int DUMMY_VERSION = 70016;

    std::vector<uint256> vHave;

    CBlockLocator() = default;

    explicit CBlockLocator(std::vector<uint256>&& have) : vHave(std::move(have)) {}

    SERIALIZE_METHODS(CBlockLocator, obj)
    {
        int nVersion = DUMMY_VERSION;
        READWRITE(nVersion);
        READWRITE(obj.vHave);
    }

    void SetNull()
    {
        vHave.clear();
    }

    bool IsNull() const
    {
        return vHave.empty();
    }
};

#endif // BITCOIN_PRIMITIVES_BLOCK_H
