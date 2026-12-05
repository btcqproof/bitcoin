// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_INTERNAL_MINER_H
#define BITCOIN_NODE_INTERNAL_MINER_H

#include <script/script.h>
#include <sync.h>
#include <uint256.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace node {
struct NodeContext;

/**
 * BTCQ: a simple built-in CPU miner, switched on and off with the setgenerate RPC and from the
 * desktop app. Each thread builds a block template paying to one output script and searches its
 * own slice of the nonce space; a template is refreshed when the tip changes or every 30 seconds,
 * so new transactions are picked up. Outside regtest it waits while the node has no peers or is
 * still syncing, so it never mines a private fork or an old chain by accident.
 */
class InternalMiner
{
public:
    explicit InternalMiner(NodeContext& node) : m_node{node} {}
    ~InternalMiner() { Stop(); }

    void Start(const CScript& coinbase_script, const std::string& address, int threads) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void Stop() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    struct Status {
        bool running{false};
        int threads{0};
        std::string address;
        double hashrate{0};      //!< hashes per second, over the last few seconds
        uint64_t hashes{0};      //!< total since start
        uint64_t blocks_found{0};
        std::string state;       //!< "mining", "waiting for peers", "waiting for sync", "stopped"
        uint256 last_block;
    };
    Status GetStatus() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    void Thread(int index, int count);
    bool ReadyToMine();

    NodeContext& m_node;
    Mutex m_mutex;
    std::vector<std::thread> m_threads GUARDED_BY(m_mutex);
    CScript m_script GUARDED_BY(m_mutex);
    std::string m_address GUARDED_BY(m_mutex);
    uint256 m_last_block GUARDED_BY(m_mutex);
    std::atomic<bool> m_stop{false};
    std::atomic<bool> m_waiting_peers{false};
    std::atomic<bool> m_waiting_sync{false};
    std::atomic<uint64_t> m_hashes{0};
    std::atomic<uint64_t> m_blocks{0};
    // Hashrate sample, updated by GetStatus().
    int64_t m_sample_time GUARDED_BY(m_mutex){0};
    uint64_t m_sample_hashes GUARDED_BY(m_mutex){0};
    double m_rate GUARDED_BY(m_mutex){0};
};
} // namespace node

#endif // BITCOIN_NODE_INTERNAL_MINER_H
