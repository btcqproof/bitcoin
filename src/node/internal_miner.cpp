// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/internal_miner.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/merkle.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <interfaces/mining.h>
#include <logging.h>
#include <net.h>
#include <node/context.h>
#include <pow.h>
#include <primitives/block.h>
#include <util/chaintype.h>
#include <util/signalinterrupt.h>
#include <util/threadnames.h>
#include <util/time.h>
#include <validation.h>

#include <chrono>
#include <cstring>
#include <limits>

namespace node {

static constexpr auto TEMPLATE_REFRESH{std::chrono::seconds{30}};
static constexpr uint32_t HASHES_PER_CHECK{0x4000};

void InternalMiner::Start(const CScript& coinbase_script, const std::string& address, int threads)
{
    Stop();
    LOCK(m_mutex);
    m_script = coinbase_script;
    m_address = address;
    m_stop = false;
    m_hashes = 0;
    m_blocks = 0;
    m_sample_time = 0;
    m_sample_hashes = 0;
    m_rate = 0;
    m_last_block.SetNull();
    for (int i = 0; i < threads; ++i) {
        m_threads.emplace_back(&InternalMiner::Thread, this, i, threads);
    }
    LogInfo("Built-in miner started: %d thread(s), paying to %s\n", threads, address);
}

void InternalMiner::Stop()
{
    std::vector<std::thread> threads;
    {
        LOCK(m_mutex);
        if (m_threads.empty()) return;
        m_stop = true;
        threads.swap(m_threads);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    m_waiting_peers = false;
    m_waiting_sync = false;
    LogInfo("Built-in miner stopped\n");
}

InternalMiner::Status InternalMiner::GetStatus()
{
    LOCK(m_mutex);
    Status st;
    st.running = !m_threads.empty();
    st.threads = m_threads.size();
    st.address = m_address;
    st.hashes = m_hashes;
    st.blocks_found = m_blocks;
    st.last_block = m_last_block;
    const int64_t now{TicksSinceEpoch<std::chrono::milliseconds>(SteadyClock::now())};
    if (!st.running) {
        m_rate = 0;
        m_sample_time = 0;
    } else if (m_sample_time == 0) {
        m_sample_time = now;
        m_sample_hashes = st.hashes;
    } else if (now - m_sample_time >= 2000) {
        m_rate = double(st.hashes - m_sample_hashes) * 1000.0 / double(now - m_sample_time);
        m_sample_time = now;
        m_sample_hashes = st.hashes;
    }
    st.hashrate = m_rate;
    if (!st.running) {
        st.state = "stopped";
    } else if (m_waiting_sync) {
        st.state = "waiting for sync";
    } else if (m_waiting_peers) {
        st.state = "waiting for peers";
    } else {
        st.state = "mining";
    }
    return st;
}

bool InternalMiner::ReadyToMine()
{
    ChainstateManager& chainman{*m_node.chainman};
    // Regtest is local: no sync to wait for and no peers needed.
    if (chainman.GetParams().GetChainType() == ChainType::REGTEST) {
        m_waiting_sync = false;
        m_waiting_peers = false;
        return true;
    }
    if (!m_node.connman || m_node.connman->GetNodeCount(ConnectionDirection::Both) == 0) {
        m_waiting_peers = true;
        return false;
    }
    m_waiting_peers = false;
    m_waiting_sync = chainman.IsInitialBlockDownload();
    return !m_waiting_sync;
}

void InternalMiner::Thread(int index, int count)
{
    util::ThreadRename(strprintf("btcqminer.%d", index));
    ChainstateManager& chainman{*m_node.chainman};
    CScript script;
    {
        LOCK(m_mutex);
        script = m_script;
    }
    auto pause = [&] {
        for (int i = 0; i < 10 && !m_stop && !chainman.m_interrupt; ++i) UninterruptibleSleep(std::chrono::milliseconds{100});
    };

    while (!m_stop && !chainman.m_interrupt) {
        if (!m_node.mining || !ReadyToMine()) {
            pause();
            continue;
        }
        std::unique_ptr<interfaces::BlockTemplate> tmpl;
        try {
            tmpl = m_node.mining->createNewBlock({.coinbase_output_script = script}, /*cooldown=*/false);
        } catch (const std::exception& e) {
            LogWarning("Built-in miner: cannot create a block template: %s\n", e.what());
        }
        if (!tmpl) {
            pause();
            continue;
        }
        CBlock block{tmpl->getBlock()};
        block.hashMerkleRoot = BlockMerkleRoot(block);
        const auto target{DeriveTarget(block.nBits, chainman.GetConsensus().powLimit)};
        if (!target) {
            pause();
            continue;
        }

        // The 80-byte header; the first 64 bytes are hashed once (midstate), then only the
        // last 16 bytes, which hold the nonce, are hashed per try.
        unsigned char header[80];
        WriteLE32(header, uint32_t(block.nVersion));
        std::memcpy(header + 4, block.hashPrevBlock.begin(), 32);
        std::memcpy(header + 36, block.hashMerkleRoot.begin(), 32);
        WriteLE32(header + 68, block.nTime);
        WriteLE32(header + 72, block.nBits);
        CSHA256 midstate;
        midstate.Write(header, 64);

        const uint32_t slice{std::numeric_limits<uint32_t>::max() / uint32_t(count)};
        uint32_t nonce{uint32_t(index) * slice};
        const uint32_t last{nonce + slice - 1};
        const auto started{SteadyClock::now()};
        bool found{false};
        uint256 found_hash;

        while (!m_stop && !found) {
            uint32_t done{0};
            for (; done < HASHES_PER_CHECK; ++done) {
                WriteLE32(header + 76, nonce);
                unsigned char h1[CSHA256::OUTPUT_SIZE];
                CSHA256 s{midstate};
                s.Write(header + 64, 16).Finalize(h1);
                uint256 hash;
                CSHA256().Write(h1, sizeof(h1)).Finalize(hash.begin());
                if (UintToArith256(hash) <= *target) {
                    found = true;
                    found_hash = hash;
                    ++done;
                    break;
                }
                if (nonce == last) {
                    ++done;
                    break;
                }
                ++nonce;
            }
            m_hashes += done;
            if (found || nonce == last || chainman.m_interrupt) break;
            const uint256 tip{WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockHash())};
            if (tip != block.hashPrevBlock) break;
            if (SteadyClock::now() - started > TEMPLATE_REFRESH) break;
        }
        if (!found) continue;

        block.nNonce = nonce;
        auto shared{std::make_shared<const CBlock>(std::move(block))};
        bool new_block{false};
        if (chainman.ProcessNewBlock(shared, /*force_processing=*/true, /*min_pow_checked=*/true, &new_block) && new_block) {
            ++m_blocks;
            LOCK(m_mutex);
            m_last_block = shared->GetHash();
            LogInfo("Built-in miner found block %s\n", m_last_block.GetHex());
        }
    }
}

} // namespace node
