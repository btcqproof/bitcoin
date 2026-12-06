#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet tools for P2QSH scripts: getmldsapubkey, signp2qsh and decodescript's p2qsh field.

Two wallets (Alice and Bob) on a post-quantum-only chain run an atomic swap HTLC
(claim with the preimage, refund after the lock time) and a 2-of-3 multisig, signing
only with the node's RPCs. See doc/btcq/p2qsh.md.
"""
import hashlib
from decimal import Decimal

from test_framework.script import (
    CScript,
    OP_2,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CODESEPARATOR,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_IF,
    OP_NUMEQUAL,
    OP_SHA256,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class WalletP2QSHTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=pqonly"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("alice")
        node.createwallet("bob")
        node.createwallet("carol")
        self.alice, self.bob, self.carol = (node.get_wallet_rpc(w) for w in ("alice", "bob", "carol"))
        self.miner = self.alice.getnewaddress()
        self.generatetoaddress(node, 110, self.miner)

        self.addr_a, self.addr_b, self.addr_c = self.alice.getnewaddress(), self.bob.getnewaddress(), self.carol.getnewaddress()
        self.pk_a = bytes.fromhex(self.alice.getmldsapubkey(self.addr_a)["pubkey"])
        self.pk_b = bytes.fromhex(self.bob.getmldsapubkey(self.addr_b)["pubkey"])
        self.pk_c = bytes.fromhex(self.carol.getmldsapubkey(self.addr_c)["pubkey"])

        self.test_getmldsapubkey()
        self.test_htlc()
        self.test_multisig()

    def test_getmldsapubkey(self):
        self.log.info("getmldsapubkey returns the key whose SHA256 is the address's program")
        info = self.alice.getmldsapubkey(self.addr_a)
        assert_equal(len(self.pk_a), 1952)
        assert_equal(hashlib.sha256(self.pk_a).hexdigest(), info["pubkey_sha256"])
        assert_equal(self.alice.getaddressinfo(self.addr_a)["witness_program"], info["pubkey_sha256"])
        assert_raises_rpc_error(-4, "does not hold the private key", self.alice.getmldsapubkey, self.addr_b)
        assert_raises_rpc_error(-5, "Invalid address", self.alice.getmldsapubkey, "nonsense")

    def fund(self, script):
        """Send 1 coin from Alice to the P2QSH output of script; return (txid, vout, address)."""
        node = self.nodes[0]
        decoded = node.decodescript(script.hex())
        address = decoded["p2qsh"]["address"]
        assert address.startswith("bcrt1r")
        assert_equal(node.decodescript(decoded["p2qsh"]["hex"])["type"], "witness_v3_qscripthash")
        txid = self.alice.sendtoaddress(address, 1)
        vout = next(o["n"] for o in node.getrawtransaction(txid, True)["vout"] if o["scriptPubKey"].get("address") == address)
        self.generatetoaddress(node, 1, self.miner)
        return txid, vout, address

    def spend_tx(self, txid, vout, to_address, locktime=0):
        return self.nodes[0].createrawtransaction([{"txid": txid, "vout": vout, "sequence": 0xfffffffe}],
                                                  {to_address: Decimal("0.999")}, locktime)

    def test_htlc(self):
        node = self.nodes[0]
        self.log.info("Atomic swap HTLC: Bob claims with the preimage, signing with his wallet")
        preimage = b"btcq wallet swap secret".ljust(32, b"\x00")
        locktime = node.getblockcount() + 20
        htlc = CScript([OP_IF, OP_SHA256, hashlib.sha256(preimage).digest(), OP_EQUALVERIFY, self.pk_b, OP_CHECKSIG,
                        OP_ELSE, locktime, OP_CHECKLOCKTIMEVERIFY, OP_DROP, self.pk_a, OP_CHECKSIG, OP_ENDIF])
        txid, vout, _ = self.fund(htlc)
        claim = self.spend_tx(txid, vout, self.bob.getnewaddress())

        res = self.bob.signp2qsh(claim, 0, htlc.hex(), self.addr_b, None, ["sig", "00" * 32, "01"])
        assert_equal(res["complete"], False)
        assert "EQUALVERIFY" in res["error"]
        assert_raises_rpc_error(-4, "does not hold the private key", self.bob.signp2qsh, claim, 0, htlc.hex(), self.addr_a)
        assert_raises_rpc_error(-8, "does not spend a P2QSH output of this script", self.bob.signp2qsh, claim, 0, "51", self.addr_b)
        assert_raises_rpc_error(-8, "Input index out of range", self.bob.signp2qsh, claim, 1, htlc.hex(), self.addr_b)
        # Alice's key does not satisfy the claim path.
        res = self.alice.signp2qsh(claim, 0, htlc.hex(), self.addr_a, None, ["sig", preimage.hex(), "01"])
        assert_equal(res["complete"], False)

        res = self.bob.signp2qsh(claim, 0, htlc.hex(), self.addr_b, None, ["sig", preimage.hex(), "01"])
        assert_equal(res["complete"], True)
        assert_equal(len(res["signature"]) // 2, 3309)
        claim_txid = node.sendrawtransaction(res["hex"])
        self.generatetoaddress(node, 1, self.miner)
        assert_equal(self.bob.gettransaction(claim_txid)["confirmations"], 1)

        self.log.info("Without a witness, signp2qsh returns only the signature, to combine by hand")
        # The output is spent now, so it is given in prevtxs.
        prevtx = {"txid": txid, "vout": vout, "scriptPubKey": node.decodescript(htlc.hex())["p2qsh"]["hex"], "amount": 1}
        refund_check = self.spend_tx(txid, vout, self.alice.getnewaddress())
        res = self.bob.signp2qsh(refund_check, 0, htlc.hex(), self.addr_b, [prevtx])
        assert_raises_rpc_error(-8, "unknown: give it in prevtxs", self.bob.signp2qsh, refund_check, 0, htlc.hex(), self.addr_b)
        assert "complete" not in res and len(res["signature"]) // 2 == 3309

        self.log.info("Atomic swap HTLC: Alice is refunded, but only after the lock time")
        txid, vout, _ = self.fund(htlc)
        refund = self.spend_tx(txid, vout, self.alice.getnewaddress(), locktime=locktime)
        res = self.alice.signp2qsh(refund, 0, htlc.hex(), self.addr_a, None, ["sig", ""])
        assert_equal(res["complete"], True)
        assert_raises_rpc_error(-26, "non-final", node.sendrawtransaction, res["hex"])
        self.generatetoaddress(node, locktime - node.getblockcount(), self.miner)
        node.sendrawtransaction(res["hex"])
        self.generatetoaddress(node, 1, self.miner)

    def test_multisig(self):
        node = self.nodes[0]
        self.log.info("2-of-3 multisig across three wallets: Alice signs, Bob adds his signature and finishes")
        multisig = CScript([self.pk_a, OP_CHECKSIG, self.pk_b, OP_CHECKSIGADD, self.pk_c, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL])
        txid, vout, _ = self.fund(multisig)
        tx = self.spend_tx(txid, vout, self.carol.getnewaddress())
        sig_a = self.alice.signp2qsh(tx, 0, multisig.hex(), self.addr_a)["signature"]
        # Stack items bottom first: Carol's slot (empty), Bob's, Alice's.
        res = self.bob.signp2qsh(tx, 0, multisig.hex(), self.addr_b, None, ["", "sig", sig_a])
        assert_equal(res["complete"], True)
        one_sig = self.bob.signp2qsh(tx, 0, multisig.hex(), self.addr_b, None, ["", "sig", ""])
        assert_equal(one_sig["complete"], False)
        node.sendrawtransaction(res["hex"])
        self.generatetoaddress(node, 1, self.miner)

        self.log.info("signrawtransactionwithwallet keeps a P2QSH witness when it signs the other inputs")
        txid, vout, _ = self.fund(multisig)
        wallet_utxo = self.alice.listunspent()[0]
        tx = node.createrawtransaction([{"txid": txid, "vout": vout}, {"txid": wallet_utxo["txid"], "vout": wallet_utxo["vout"]}],
                                       {self.carol.getnewaddress(): Decimal("0.999") + wallet_utxo["amount"] - Decimal("0.001")})
        sig_a = self.alice.signp2qsh(tx, 0, multisig.hex(), self.addr_a)["signature"]
        res = self.bob.signp2qsh(tx, 0, multisig.hex(), self.addr_b, None, ["", "sig", sig_a])
        assert_equal(res["complete"], True)
        signed = self.alice.signrawtransactionwithwallet(res["hex"])
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node, 1, self.miner)

        self.log.info("signp2qsh refuses scripts with OP_CODESEPARATOR")
        assert_raises_rpc_error(-8, "OP_CODESEPARATOR", self.bob.signp2qsh, tx, 0,
                                CScript([OP_CODESEPARATOR, self.pk_b, OP_CHECKSIG]).hex(), self.addr_b)

        self.log.info("decodescript gives no P2QSH address for scripts that could never be spent there")
        p2mldsa_spk = self.alice.getaddressinfo(self.addr_a)["scriptPubKey"]
        assert "p2qsh" not in node.decodescript(p2mldsa_spk)
        assert "p2qsh" not in node.decodescript("6a0101")
        ecdsa_key = bytes.fromhex("02" + "11" * 32)
        for script in (CScript([ecdsa_key, OP_CHECKSIG]),                                   # P2PK
                       CScript([OP_DUP, OP_HASH160, b"\x11" * 20, OP_EQUALVERIFY, OP_CHECKSIG]),  # P2PKH
                       CScript([OP_2, self.pk_a, self.pk_b, OP_2, OP_CHECKMULTISIG]),        # CHECKMULTISIG is disabled
                       CScript([b"\x11" * 100, OP_CHECKSIG])):                               # not an ML-DSA key
            assert "p2qsh" not in node.decodescript(script.hex()), script
        assert "p2qsh" in node.decodescript(CScript([self.pk_a, OP_CHECKSIG]).hex())


if __name__ == "__main__":
    WalletP2QSHTest(__file__).main()
