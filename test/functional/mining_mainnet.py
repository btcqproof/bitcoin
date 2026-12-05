#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mining on an alternate mainnet

Test mining related RPCs that involve difficulty adjustment, which
regtest doesn't have.

It uses an alternate mainnet chain. See data/README.md for how it was generated.

BTCQ: mainnet adjusts the difficulty at every block (ASERT, half-life one day) instead
of every 2016 blocks, and its minimum difficulty is 1, so a retarget period of
pre-mined blocks is neither needed nor feasible on a CPU. The alternate BTCQ mainnet
chain has two blocks, 2 minutes apart, which is faster than the 10 minute target:
the difficulty rises a little at each block. The coinbase pays to a P2MLDSA output,
as mainnet allows only P2MLDSA and OP_RETURN outputs.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
)
from test_framework.blocktools import (
    DIFF_1_N_BITS,
    DIFF_1_TARGET,
    create_coinbase,
    nbits_str,
    target_str
)

from test_framework.messages import (
    CBlock,
    uint256_from_compact,
)
from test_framework.script import (
    CScript,
    OP_2,
)

import json
import os

# See data/README.md
COINBASE_SCRIPT_PUBKEY = "5220" + "11" * 32  # P2MLDSA (witness v2) output, unspendable

# Expected targets, from aserti3-2d (src/pow.cpp CalculateASERT) with the genesis block as
# anchor (target DIFF_1, its parent one spacing earlier) and blocks 120 seconds apart.
BLOCK_2_N_BITS = 0x1d00ff04  # 480 seconds ahead of schedule
BLOCK_3_N_BITS = 0x1d00fe09  # 960 seconds ahead of schedule


def difficulty(nbits):
    return DIFF_1_TARGET / uint256_from_compact(nbits)


class MiningMainnetTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = "" # main

    def add_options(self, parser):
        parser.add_argument(
            '--datafile',
            default='data/mainnet_alt.json',
            help='Block data file (default: %(default)s)',
        )

    def mine(self, height, prev_hash, blocks, node):
        self.log.debug(f"height={height}")
        block = CBlock()
        block.nVersion = blocks['versions'][height - 1]
        block.hashPrevBlock = int(prev_hash, 16)
        block.nTime = blocks['timestamps'][height - 1]
        block.nBits = blocks['bits'][height - 1]
        block.nNonce = blocks['nonces'][height - 1]
        block.vtx = [create_coinbase(height=height, script_pubkey=CScript(bytes.fromhex(COINBASE_SCRIPT_PUBKEY)), halving_period=210000)]
        block.hashMerkleRoot = block.calc_merkle_root()
        block_hex = block.serialize(with_witness=False).hex()
        self.log.debug(block_hex)
        assert_equal(node.submitblock(block_hex), None)
        prev_hash = node.getbestblockhash()
        assert_equal(prev_hash, block.hash_hex)
        return prev_hash

    def check_assumptions(self):
        assert_equal(CScript(bytes.fromhex(COINBASE_SCRIPT_PUBKEY))[0], OP_2)
        assert difficulty(BLOCK_2_N_BITS) > 1
        assert difficulty(BLOCK_3_N_BITS) > difficulty(BLOCK_2_N_BITS)

    def run_test(self):
        self.check_assumptions()
        node = self.nodes[0]
        # Clear disk space warning
        node.stderr.seek(0)
        node.stderr.truncate()
        self.log.info("Load alternative mainnet blocks")
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), self.options.datafile)
        prev_hash = node.getbestblockhash()
        blocks = None
        with open(path) as f:
            blocks = json.load(f)
            n_blocks = len(blocks['timestamps'])
            assert_equal(n_blocks, 2)
        assert_equal(blocks['bits'], [DIFF_1_N_BITS, BLOCK_2_N_BITS])

        # Mine the first block, at the minimum difficulty
        prev_hash = self.mine(1, prev_hash, blocks, node)
        assert_equal(node.getblockcount(), 1)

        self.log.info("Check difficulty adjustment with getmininginfo")
        mining_info = node.getmininginfo()
        assert_equal(mining_info['difficulty'], 1)
        assert_equal(mining_info['bits'], nbits_str(DIFF_1_N_BITS))
        assert_equal(mining_info['target'], target_str(DIFF_1_TARGET))

        assert_equal(mining_info['next']['height'], 2)
        assert_approx(mining_info['next']['difficulty'], difficulty(BLOCK_2_N_BITS))
        assert_equal(mining_info['next']['bits'], nbits_str(BLOCK_2_N_BITS))
        assert_equal(mining_info['next']['target'], target_str(uint256_from_compact(BLOCK_2_N_BITS)))

        # Mine the second block, at the higher difficulty
        height = 2
        prev_hash = self.mine(height, prev_hash, blocks, node)
        assert_equal(node.getblockcount(), height)

        mining_info = node.getmininginfo()
        assert_approx(mining_info['difficulty'], difficulty(BLOCK_2_N_BITS))
        assert_equal(mining_info['bits'], nbits_str(BLOCK_2_N_BITS))
        assert_equal(mining_info['next']['bits'], nbits_str(BLOCK_3_N_BITS))

        self.log.info("getblock RPC should show historical target")
        block_info = node.getblock(node.getblockhash(1))

        assert_equal(block_info['difficulty'], 1)
        assert_equal(block_info['bits'], nbits_str(DIFF_1_N_BITS))
        assert_equal(block_info['target'], target_str(DIFF_1_TARGET))


if __name__ == '__main__':
    MiningMainnetTest(__file__).main()
