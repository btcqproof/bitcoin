#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mainnet difficulty as seen by the mining RPCs.

BTCQ: mainnet sets the target of every block with ASERT (half-life 6 hours) from an anchor
target of about 100 TH/s, not from the genesis block's minimum difficulty, and eases the
target for a block that comes at least one hour after its parent (late-block easing in whole
hours). See doc/btcq/chain-security.md.

Bitcoin's version of this test replayed a pre-mined retarget period; at the anchor difficulty
even one BTCQ mainnet block cannot be mined on a CPU. Instead the node is started with
-mocktime at several distances from the genesis time and the next block's target, as
reported by getmininginfo and getblocktemplate, is checked.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
)
from test_framework.blocktools import (
    DIFF_1_N_BITS,
    DIFF_1_TARGET,
    nbits_str,
    target_str,
)
from test_framework.messages import uint256_from_compact

ANCHOR_N_BITS = 0x1a013370  # consensus.asert_anchor_bits
HALF_LIFE = 6 * 60 * 60     # consensus.asert_half_life
LATE_STEP = 60 * 60         # consensus.asert_late_step


def difficulty(nbits):
    return DIFF_1_TARGET / uint256_from_compact(nbits)


class MiningMainnetTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = ""  # main

    def next_block(self, mocktime):
        self.restart_node(0, extra_args=[f"-mocktime={mocktime}"])
        node = self.nodes[0]
        node.stderr.seek(0)
        node.stderr.truncate()
        return node.getmininginfo()["next"]

    def run_test(self):
        node = self.nodes[0]
        genesis = node.getblockheader(node.getbestblockhash())
        genesis_time = genesis["time"]
        anchor_difficulty = difficulty(ANCHOR_N_BITS)
        assert 13_900_000 < anchor_difficulty < 14_000_000

        self.log.info("The genesis block itself is at the minimum difficulty")
        assert_equal(genesis["bits"], nbits_str(DIFF_1_N_BITS))
        assert_equal(genesis["difficulty"], 1)
        assert_equal(genesis["target"], target_str(DIFF_1_TARGET))

        self.log.info("Block 1 is targeted at the anchor, not at the minimum difficulty")
        # Before the genesis time a block 1 can only be timestamped just after it.
        nxt = self.next_block(genesis_time - 3 * 60 * 60)
        assert_equal(nxt["height"], 1)
        assert_equal(nxt["bits"], nbits_str(ANCHOR_N_BITS))
        assert_equal(nxt["target"], target_str(uint256_from_compact(ANCHOR_N_BITS)))
        assert_approx(nxt["difficulty"], anchor_difficulty)
        assert_equal(self.nodes[0].getdifficulty(), 1)

        self.log.info("Late-block easing: nothing changes within the first hour")
        nxt = self.next_block(genesis_time + LATE_STEP - 1)
        assert_equal(nxt["bits"], nbits_str(ANCHOR_N_BITS))

        self.log.info("Late-block easing: each whole hour without a block lowers the difficulty")
        for steps in (1, 2, 6, 12):
            nxt = self.next_block(genesis_time + steps * LATE_STEP)
            assert_approx(nxt["difficulty"], anchor_difficulty / 2 ** (steps * LATE_STEP / HALF_LIFE), vspan=anchor_difficulty * 0.002)
            # Constant inside the hour: a timestamp rolled by seconds keeps the same target.
            assert_equal(self.next_block(genesis_time + steps * LATE_STEP + LATE_STEP - 1)["bits"], nxt["bits"])


if __name__ == '__main__':
    MiningMainnetTest(__file__).main()
