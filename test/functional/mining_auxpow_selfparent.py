#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A BTCQ block must not serve as the AuxPoW parent of another BTCQ block.

Block A is merge-mined; its "parent" is block P, a BTCQ block built on top of A whose
coinbase commits to A's hash. Solving P once would otherwise make both A and P valid.
"""
import struct

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, hash256, ser_compact_size, uint256_from_compact
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MM_HEADER = b"\xfa\xbemm"


def parent_coinbase_legacy(aux_hash_hex):
    tx = CTransaction()
    script = b"\x03\x01\x02\x03" + bytes.fromhex(aux_hash_hex) + struct.pack("<II", 1, 0)
    tx.vin = [CTxIn(COutPoint(0, 0xffffffff), script, 0xffffffff)]
    tx.vout = [CTxOut(50 * 10**8, b"\x51")]
    return tx


def build_auxpow(tx, bits):
    txid = hash256(tx.serialize_without_witness())
    target, nonce = uint256_from_compact(bits), 0
    while True:
        header = struct.pack("<i", 0x20000000) + b"\x00" * 32 + txid + struct.pack("<III", 1700000000, 0x207fffff, nonce)
        if int.from_bytes(hash256(header), "little") <= target:
            break
        nonce += 1
    return (tx.serialize_without_witness() + b"\x00" * 32 + ser_compact_size(0) + struct.pack("<i", 0)
            + ser_compact_size(0) + struct.pack("<i", 0) + header).hex()


class AuxpowSelfParentTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        addr = node.get_deterministic_priv_key().address
        spk = bytes.fromhex(node.validateaddress(addr)["scriptPubKey"])
        self.generatetoaddress(node, 5, addr)

        aux = node.createauxblock(addr)
        ha, h = aux["hash"], aux["height"]

        # P: child of A whose coinbase commits to A's hash, as a parent chain coinbase would.
        cb = create_coinbase(h + 1, script_pubkey=spk)
        cb.vin[0].scriptSig = bytes(cb.vin[0].scriptSig) + MM_HEADER + bytes.fromhex(ha) + struct.pack("<II", 1, 0)
        p = create_block(int(ha, 16), cb, ntime=node.getblockheader(node.getbestblockhash())["time"] + 600, height=h + 1)
        p.hashMerkleRoot = p.calc_merkle_root()
        p.solve()
        header = p.serialize()[:80]
        auxpow = (cb.serialize_without_witness() + b"\x00" * 32 + ser_compact_size(0) + struct.pack("<i", 0)
                  + ser_compact_size(0) + struct.pack("<i", 0) + header).hex()

        self.log.info("A BTCQ block whose coinbase commits to a merged-mining root is refused")
        # A itself is backed by one valid proof of work (P's header), so it may stand; P may not.
        assert_equal(node.submitauxblock(ha, auxpow), True)
        assert_equal(node.submitblock(p.serialize().hex()), "bad-cb-auxpow-commitment")
        assert_equal(node.getbestblockhash(), ha)
        # P's proof of work was spent on A: P is refused as a header too, and not counted as work.
        assert_raises_rpc_error(-25, "bad-cb-auxpow-commitment", node.submitheader, header.hex())
        assert p.hash_hex not in [t["hash"] for t in node.getchaintips()]

        self.log.info("A block whose header was accepted first is marked invalid once an AuxPoW proves its coinbase")
        aux3 = node.createauxblock(addr)
        h3 = aux3["hash"]
        # Q: a sibling of A3 (same parent) whose coinbase commits to A3's hash.
        cbq = create_coinbase(aux3["height"], script_pubkey=spk)
        cbq.vin[0].scriptSig = bytes(cbq.vin[0].scriptSig) + MM_HEADER + bytes.fromhex(h3) + struct.pack("<II", 1, 0)
        q = create_block(int(aux3["previousblockhash"], 16), cbq, ntime=node.getblockheader(node.getbestblockhash())["time"] + 1, height=aux3["height"])
        q.hashMerkleRoot = q.calc_merkle_root()
        q.solve()
        node.submitheader(q.serialize()[:80].hex())
        assert_equal({t["hash"]: t["status"] for t in node.getchaintips()}[q.hash_hex], "headers-only")
        auxpow_q = (cbq.serialize_without_witness() + b"\x00" * 32 + ser_compact_size(0) + struct.pack("<i", 0)
                    + ser_compact_size(0) + struct.pack("<i", 0) + q.serialize()[:80]).hex()
        assert_equal(node.submitauxblock(h3, auxpow_q), True)
        assert_equal(node.getbestblockhash(), h3)
        assert_equal({t["hash"]: t["status"] for t in node.getchaintips()}[q.hash_hex], "invalid")
        assert_equal(node.submitblock(q.serialize().hex()), "duplicate-invalid")
        h = aux3["height"]

        self.log.info("A block refused for its commitment is marked invalid, not downloaded again")
        p2_aux = node.createauxblock(addr)
        cb2 = create_coinbase(p2_aux["height"], script_pubkey=spk)
        cb2.vin[0].scriptSig = bytes(cb2.vin[0].scriptSig) + MM_HEADER + bytes(32) + struct.pack("<II", 1, 0)
        p2 = create_block(int(p2_aux["previousblockhash"], 16), cb2, ntime=node.getblockheader(node.getbestblockhash())["time"] + 1, height=p2_aux["height"])
        p2.hashMerkleRoot = p2.calc_merkle_root()
        p2.solve()
        assert_equal(node.submitblock(p2.serialize().hex()), "bad-cb-auxpow-commitment")
        assert_equal({t["hash"]: t["status"] for t in node.getchaintips()}[p2.hash_hex], "invalid")
        assert_equal(node.submitblock(p2.serialize().hex()), "duplicate-invalid")

        self.log.info("AuxPoW proofs without the merged-mining header (legacy format) are refused")
        aux2 = node.createauxblock(addr)
        tx = parent_coinbase_legacy(aux2["hash"])
        assert_equal(node.submitauxblock(aux2["hash"], build_auxpow(tx, int(aux2["bits"], 16))), False)
        assert_equal(node.getblockcount(), h)

        self.log.info("Ordinary blocks are still accepted")
        self.generatetoaddress(node, 2, addr)
        assert_equal(node.getblockcount(), h + 2)

if __name__ == '__main__':
    AuxpowSelfParentTest(__file__).main()
