#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test merged mining (AuxPoW): createauxblock and submitauxblock.

A fake parent chain block commits, in its coinbase, to the hash returned by
createauxblock, and its header is ground until it meets the BTCQ target. The
merge-mined block must be accepted, relayed to a peer, kept across a restart,
and refused when the proof is wrong.
"""
import struct

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    hash256,
    ser_compact_size,
    uint256_from_compact,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MM_HEADER = b"\xfa\xbemm"


def parent_coinbase(aux_hash_hex, extra=b""):
    tx = CTransaction()
    # Root of the merged-mining tree (one chain: the block hash itself), reversed as in Namecoin,
    # then tree size 1 and nonce 0.
    script = b"\x03\x01\x02\x03" + MM_HEADER + bytes.fromhex(aux_hash_hex) + struct.pack("<II", 1, 0) + extra
    tx.vin = [CTxIn(COutPoint(0, 0xffffffff), script, 0xffffffff)]
    tx.vout = [CTxOut(50 * 10**8, b"\x51")]
    return tx


def build_auxpow(aux_hash_hex, bits, *, good_pow=True, coinbase=None):
    """Serialized AuxPoW whose parent header hash meets (or misses) the target in bits."""
    tx = coinbase or parent_coinbase(aux_hash_hex)
    txid = hash256(tx.serialize_without_witness())
    target = uint256_from_compact(bits)
    nonce = 0
    while True:
        header = struct.pack("<i", 0x20000000) + b"\x00" * 32 + txid + struct.pack("<III", 1700000000, 0x207fffff, nonce)
        meets = int.from_bytes(hash256(header), "little") <= target
        if meets == good_pow:
            break
        nonce += 1
    return (tx.serialize_without_witness()  # parent coinbase
            + b"\x00" * 32                  # hashBlock (unused)
            + ser_compact_size(0)           # coinbase Merkle branch (the parent block has one transaction)
            + struct.pack("<i", 0)          # nIndex
            + ser_compact_size(0)           # chain Merkle branch (one chain)
            + struct.pack("<i", 0)          # nChainIndex
            + header).hex()


class AuxpowTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        # node2 stays apart until the end, to sync from node0's block index after a restart.
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def sync_all(self, nodes=None):
        super().sync_all(nodes or self.nodes[:2])

    def run_test(self):
        node0, node1 = self.nodes[:2]
        addr = node0.get_deterministic_priv_key().address
        self.generatetoaddress(node0, 5, addr)

        self.log.info("createauxblock returns a block to merge-mine")
        aux = node0.createauxblock(addr)
        assert_equal(aux["previousblockhash"], node0.getbestblockhash())
        assert_equal(aux["height"], 6)
        assert_equal(aux["chainid"], 0x7333)
        # Polling again for the same address returns the same block.
        assert_equal(node0.createauxblock(addr)["hash"], aux["hash"])
        bits = int(aux["bits"], 16)

        self.log.info("Proofs that are wrong are refused")
        assert_equal(node0.submitauxblock(aux["hash"], build_auxpow(aux["hash"], bits, good_pow=False)), False)
        other = "00" * 31 + "01"
        assert_equal(node0.submitauxblock(aux["hash"], build_auxpow(aux["hash"], bits, coinbase=parent_coinbase(other))), False)
        two_headers = parent_coinbase(aux["hash"], extra=MM_HEADER + bytes(40))
        assert_equal(node0.submitauxblock(aux["hash"], build_auxpow(aux["hash"], bits, coinbase=two_headers)), False)
        assert_raises_rpc_error(-8, "Block hash unknown", node0.submitauxblock, "11" * 32, build_auxpow(aux["hash"], bits))
        assert_raises_rpc_error(-22, "AuxPoW decode failed", node0.submitauxblock, aux["hash"], "00")
        assert_equal(node0.getblockcount(), 5)

        self.log.info("A valid proof is accepted and relayed")
        assert_equal(node0.submitauxblock(aux["hash"], build_auxpow(aux["hash"], bits)), True)
        assert_equal(node0.getbestblockhash(), aux["hash"])
        header = node0.getblockheader(aux["hash"])
        assert header["version"] & 0x100
        self.sync_blocks(self.nodes[:2])
        assert_equal(node1.getbestblockhash(), aux["hash"])

        self.log.info("Merge-mined and directly mined blocks mix")
        self.generatetoaddress(node1, 2, addr)
        aux2 = node1.createauxblock(addr)
        assert_equal(node1.submitauxblock(aux2["hash"], build_auxpow(aux2["hash"], int(aux2["bits"], 16))), True)
        self.sync_blocks(self.nodes[:2])
        assert_equal(node0.getblockcount(), 9)

        self.log.info("A stale block is refused once the tip changed")
        stale = node0.createauxblock(addr)
        self.generatetoaddress(node0, 1, addr)
        assert_raises_rpc_error(-8, "Block hash unknown", node0.submitauxblock, stale["hash"], build_auxpow(stale["hash"], bits))

        self.log.info("The proofs survive a restart (block index on disk) and a resync from scratch")
        best = node0.getbestblockhash()
        header_hex = node0.getblockheader(aux["hash"], False)
        assert len(header_hex) > 160  # 80-byte header followed by the AuxPoW
        assert parent_coinbase(aux["hash"]).serialize_without_witness().hex() in header_hex
        self.restart_node(0, extra_args=["-checkblocks=0", "-checklevel=4"])
        assert_equal(node0.getbestblockhash(), best)
        assert_equal(node0.verifychain(4, 0), True)
        # After a restart the proofs are only in the block index database; they are read back for headers.
        assert_equal(node0.getblockheader(aux["hash"], False), header_hex)
        assert_equal(node0.getblockheader(aux["hash"])["version"] & 0x100, 0x100)

        self.log.info("Rewriting a block index entry (status change) keeps its proof")
        node0.invalidateblock(aux["hash"])
        assert_equal(node0.getblockcount(), 5)
        node0.reconsiderblock(aux["hash"])
        assert_equal(node0.getbestblockhash(), best)
        self.restart_node(0, extra_args=["-checkblocks=0", "-checklevel=4"])
        assert_equal(node0.getblockheader(aux["hash"], False), header_hex)

        self.log.info("A new node syncs headers with their proofs from the restarted node")
        self.connect_nodes(2, 0)
        self.sync_blocks([node0, self.nodes[2]])
        assert_equal(self.nodes[2].getblockheader(aux["hash"], False), header_hex)
        assert_equal(self.nodes[2].getblockheader(aux2["hash"], False), node0.getblockheader(aux2["hash"], False))
        self.stop_node(1)
        self.start_node(1, extra_args=["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks(self.nodes[:2])
        assert_equal(node1.getbestblockhash(), best)

        self.log.info("Only P2MLDSA reward addresses are accepted where outputs must be post-quantum")
        assert_raises_rpc_error(-5, "Invalid address", node0.createauxblock, "notanaddress")


if __name__ == '__main__':
    AuxpowTest(__file__).main()
