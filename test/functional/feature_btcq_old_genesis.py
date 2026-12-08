#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test starting on a block database whose genesis block is not this network's.

BTCQ: users of pre-release builds have block data from an earlier genesis block. The node must
not just stop: it reports the problem as a plain chainstate failure (the GUI then offers to
rebuild the databases), and -reindex recovers, keeping the wallet.
"""

from pathlib import Path
import shutil
import subprocess
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class OldGenesisTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        genesis = node.getblockhash(0)
        self.generate(node, 5)
        address = node.getnewaddress()
        self.stop_node(0)

        self.log.info("Replace the block data with a chain that has another genesis block")
        # Start a separate bitcoind on testnet4 (another genesis block) in its own datadir, so it
        # writes a block database, then copy that over this node's regtest blocks and chainstate.
        other = Path(self.options.tmpdir) / "other"
        other.mkdir()
        proc = subprocess.Popen(self.nodes[0].binaries.node_argv() + [f"-datadir={other}", "-testnet4", "-connect=0",
                                "-listen=0", "-server=0", "-disablewallet", "-printtoconsole=0"])
        try:
            self.wait_until(lambda: (other / "testnet4" / "chainstate" / "CURRENT").exists(), timeout=60)
            time.sleep(2)
        finally:
            proc.terminate()
            proc.wait(timeout=60)
        regtest_dir = self.nodes[0].chain_path
        for d in ("blocks", "chainstate"):
            shutil.rmtree(regtest_dir / d)
            shutil.copytree(other / "testnet4" / d, regtest_dir / d)

        self.log.info("Without -reindex the node stops with a clear message")
        self.nodes[0].assert_start_raises_init_error(
            expected_msg="Incorrect or no genesis block found. The block database is from an earlier BTCQ test build or another network.\n"
                         "Please restart with -reindex or -reindex-chainstate to recover.")

        self.log.info("Answering yes to the GUI's 'rebuild the databases' question rebuilds onto this network's genesis and keeps the wallet")
        self.start_node(0, extra_args=["-test=reindex_after_failure_noninteractive_yes"])
        node = self.nodes[0]
        assert_equal(node.getblockhash(0), genesis)
        assert_equal(node.getblockcount(), 0)
        if self.default_wallet_name not in node.listwallets():
            node.loadwallet(self.default_wallet_name)
        assert_equal(node.getaddressinfo(address)["ismine"], True)


if __name__ == '__main__':
    OldGenesisTest(__file__).main()
