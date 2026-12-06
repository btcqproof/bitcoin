#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test -maxreorgdepth.

Once synced, a node refuses to switch to a chain that would undo more than
-maxreorgdepth blocks of its active chain, and marks the other branch invalid.
Shorter reorganizations still happen, and reconsiderblock with the limit
lifted switches to the other branch. By default there is no limit, and a deep
reorganization raises a warning in getblockchaininfo.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

DEEP_REORG_WARNING_DEPTH = 10

MAX_DEPTH = 3


class MaxReorgDepthTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[f"-maxreorgdepth={MAX_DEPTH}"], []]

    def split(self):
        self.disconnect_nodes(0, 1)

    def join(self):
        self.connect_nodes(0, 1)

    def run_test(self):
        node0, node1 = self.nodes
        self.generate(node0, 10)

        self.log.info("A reorganization within the limit happens")
        self.split()
        self.generate(node0, MAX_DEPTH - 1, sync_fun=self.no_op)
        tip1 = self.generate(node1, MAX_DEPTH, sync_fun=self.no_op)[-1]
        self.join()
        self.sync_blocks()
        assert_equal(node0.getbestblockhash(), tip1)

        self.log.info("A deeper reorganization is refused and the other branch is marked invalid")
        self.split()
        tip0 = self.generate(node0, MAX_DEPTH + 1, sync_fun=self.no_op)[-1]
        branch = self.generate(node1, MAX_DEPTH + 3, sync_fun=self.no_op)
        with node0.assert_debug_log([f"Refusing a reorganization of {MAX_DEPTH + 1} blocks"]):
            self.join()
            self.wait_until(lambda: any(t["hash"] == branch[-1] for t in node0.getchaintips()))
        assert_equal(node0.getbestblockhash(), tip0)
        tips = {t["hash"]: t["status"] for t in node0.getchaintips()}
        assert_equal(tips[branch[-1]], "invalid")

        self.log.info("Without the limit, reconsiderblock switches to the other branch")
        self.restart_node(0, extra_args=["-maxreorgdepth=0"])
        node0.reconsiderblock(branch[0])
        # Blocks received after the branch was marked invalid were not stored: fetch them again.
        self.join()
        self.sync_blocks()
        assert_equal(node0.getbestblockhash(), branch[-1])
        assert_equal(node0.getblockchaininfo()["warnings"], [])

        self.log.info("By default there is no limit, and a deep reorganization raises a warning")
        self.restart_node(0, extra_args=[])
        self.join()
        self.split()
        self.generate(node0, DEEP_REORG_WARNING_DEPTH, sync_fun=self.no_op)
        branch = self.generate(node1, DEEP_REORG_WARNING_DEPTH + 2, sync_fun=self.no_op)
        with node0.assert_debug_log([f"Deep reorganization: {DEEP_REORG_WARNING_DEPTH} blocks were replaced"]):
            self.join()
            self.sync_blocks()
        assert_equal(node0.getbestblockhash(), branch[-1])
        warnings = node0.getblockchaininfo()["warnings"]
        assert any(f"A reorganization replaced {DEEP_REORG_WARNING_DEPTH} blocks" in w for w in warnings), warnings

        self.log.info("A shallower reorganization raises no warning")
        self.restart_node(0, extra_args=[])
        self.join()
        self.split()
        self.generate(node0, DEEP_REORG_WARNING_DEPTH - 1, sync_fun=self.no_op)
        branch = self.generate(node1, DEEP_REORG_WARNING_DEPTH + 1, sync_fun=self.no_op)
        self.join()
        self.sync_blocks()
        assert_equal(node0.getbestblockhash(), branch[-1])
        assert_equal(node0.getblockchaininfo()["warnings"], [])


if __name__ == '__main__':
    MaxReorgDepthTest(__file__).main()
