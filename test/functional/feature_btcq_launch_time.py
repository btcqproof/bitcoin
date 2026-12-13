#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""No block after the genesis block is accepted before the genesis (launch) time.

MAX_FUTURE_BLOCK_TIME alone would let block 1 be mined up to 2 hours before the
genesis time. BTCQ rejects such blocks until the node's clock reaches it, and
accepts the same block once it has.
"""
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import msg_block
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class LaunchTimeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        genesis = node.getblock(node.getblockhash(0))
        launch = genesis["time"]

        self.log.info("One hour before launch, a block timestamped after the genesis is rejected")
        peer = node.add_p2p_connection(P2PDataStore())
        node.setmocktime(launch - 3600)
        block = create_block(int(genesis["hash"], 16), create_coinbase(1), ntime=launch + 1)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), "time-before-launch")
        peer.send_blocks_and_test([block], node, success=False, force_send=True, reject_reason="time-before-launch")
        assert_equal(node.getblockcount(), 0)

        self.log.info("Mining from the node also fails before launch")
        addr = node.get_deterministic_priv_key().address
        assert_raises_rpc_error(-1, "time-before-launch", node.generatetoaddress, 1, addr, called_by_framework=True)
        assert_equal(node.getblockcount(), 0)

        self.log.info("At launch the same block is accepted")
        node.setmocktime(launch + 1)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getblockcount(), 1)
        self.log.info("The peer that relayed it early was not disconnected")
        assert peer.is_connected


if __name__ == '__main__':
    LaunchTimeTest(__file__).main()
