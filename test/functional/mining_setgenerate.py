#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the built-in CPU miner: setgenerate and getgenerate.

On regtest the miner needs no peers, so it finds blocks at once. They must pay
to the given address and reach a peer; stopping the miner must stop block
production, and bad arguments must be refused.
"""
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error


class SetGenerateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        address = node.getnewaddress()

        st = node.getgenerate()
        assert_equal(st["generate"], False)
        assert_equal(st["state"], "stopped")

        self.log.info("Arguments are checked")
        assert_raises_rpc_error(-8, "An address to mine to is required", node.setgenerate, True, 1)
        assert_raises_rpc_error(-5, "Invalid address", node.setgenerate, True, 1, "notanaddress")

        self.log.info("The miner finds blocks paying to the address")
        st = node.setgenerate(True, 2, address)
        assert_equal(st["generate"], True)
        assert_equal(st["threads"], 2)
        assert_equal(st["address"], address)
        self.wait_until(lambda: node.getblockcount() >= 5, timeout=60)
        st = node.getgenerate()
        assert_equal(st["state"], "mining")
        assert_greater_than(st["blocks"], 0)
        assert_greater_than(st["hashes"], 0)
        assert "lastblock" in st

        self.log.info("Stopping the miner stops block production")
        st = node.setgenerate(False)
        assert_equal(st["generate"], False)
        height = node.getblockcount()
        time.sleep(2)
        assert_equal(node.getblockcount(), height)

        self.log.info("The mined blocks pay to the wallet and reach the peer")
        self.sync_blocks()
        coinbase = node.getblock(node.getblockhash(1), 2)["tx"][0]
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["address"], address)
        assert_greater_than(node.getbalances()["mine"]["immature"], 0)

        self.log.info("genproclimit 0 stops, -1 uses every core")
        node.setgenerate(True, -1, address)
        assert_greater_than(node.getgenerate()["threads"], 0)
        assert_equal(node.setgenerate(True, 0, address)["generate"], False)


if __name__ == '__main__':
    SetGenerateTest(__file__).main()
