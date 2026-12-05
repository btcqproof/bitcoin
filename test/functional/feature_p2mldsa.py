#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test P2MLDSA (witness v2, ML-DSA-44) outputs end to end.

Mines coinbase rewards to a P2MLDSA address, spends one of them with an
ML-DSA-44 signature made by an independent implementation (dilithium-py),
and checks that bad signatures are rejected. See doc/btcq/p2mldsa.md.

Needs the dilithium-py package (pip install dilithium-py); skipped without it.
"""
import hashlib

from test_framework.address import program_to_witness
from test_framework.key import TaggedHash
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    OP_2,
    OP_RETURN,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
    TaprootSignatureMsg,
)
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error

MLDSA_CONTEXT = b"BTCQ/P2MLDSA/v0"
MLDSA_SIGHASH_TAG = "BTCQ/MLDSASighash"
PUBKEY_SIZE = 1312
SIG_SIZE = 2420


class P2MLDSATest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        try:
            import dilithium_py  # noqa: F401
        except ImportError:
            raise SkipTest("dilithium-py is not installed")

    def run_test(self):
        from dilithium_py.ml_dsa import ML_DSA_44
        self.mldsa = ML_DSA_44
        node = self.nodes[0]

        self.log.info("Make an ML-DSA-44 key and its P2MLDSA address")
        self.pk, self.sk = ML_DSA_44._keygen_internal(hashlib.sha256(b"btcq p2mldsa functional test").digest())
        assert_equal(len(self.pk), PUBKEY_SIZE)
        program = hashlib.sha256(self.pk).digest()
        self.spk = CScript([OP_2, program])
        address = program_to_witness(2, program)
        assert address.startswith("bcrt1z")

        info = node.validateaddress(address)
        assert info["isvalid"]
        assert_equal(info["witness_version"], 2)
        assert_equal(info["scriptPubKey"], self.spk.hex())
        assert_equal(node.decodescript(self.spk.hex())["type"], "witness_v2_mldsa")

        self.log.info("Mine 101 blocks to the P2MLDSA address")
        hashes = self.generatetoaddress(node, 101, address)
        coinbase = node.getblock(hashes[0], 2)["tx"][0]
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["hex"], self.spk.hex())
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["type"], "witness_v2_mldsa")
        self.utxo = CTxOut(int(coinbase["vout"][0]["value"] * COIN), self.spk)
        self.outpoint = COutPoint(int(coinbase["txid"], 16), 0)

        self.log.info("A valid ML-DSA signature spends the coin (SIGHASH_DEFAULT)")
        tx = self.spending_tx()
        self.sign(tx, SIGHASH_DEFAULT)
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack[0]), SIG_SIZE)
        self.log.info(f"Transaction weight {tx.get_weight()} WU, {tx.get_vsize()} vbytes")

        self.log.info("Bad signatures are rejected")
        self.check_rejected(self.tampered(tx, lambda s: [bytes([s[0][0] ^ 1]) + s[0][1:], s[1]]), "Invalid ML-DSA signature")
        self.check_rejected(self.tampered(tx, lambda s: [s[0][:-1], s[1]]), "Invalid ML-DSA signature size")
        self.check_rejected(self.tampered(tx, lambda s: [s[0] + b"\x00", s[1]]), "Invalid ML-DSA signature hash type")
        self.check_rejected(self.tampered(tx, lambda s: [s[0], s[1][:-1]]), "Invalid ML-DSA public key size")
        self.check_rejected(self.tampered(tx, lambda s: [s[0]]), "P2MLDSA witness must have exactly two items")
        other_pk, _ = ML_DSA_44._keygen_internal(b"\x07" * 32)
        self.check_rejected(self.tampered(tx, lambda s: [s[0], other_pk]), "Witness program hash mismatch")
        wrong_ctx = self.spending_tx()
        self.sign(wrong_ctx, SIGHASH_DEFAULT, context=b"BTCQ/other")
        self.check_rejected(wrong_ctx, "Invalid ML-DSA signature")
        taproot_hash = self.spending_tx()
        self.sign(taproot_hash, SIGHASH_DEFAULT, tag="TapSighash")
        self.check_rejected(taproot_hash, "Invalid ML-DSA signature")

        self.log.info("The valid transaction is accepted, relayed and mined")
        assert node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]
        txid = node.sendrawtransaction(tx.serialize().hex())
        block = self.generate(node, 1)[0]
        assert txid in node.getblock(block)["tx"]
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["type"], "witness_v2_mldsa")

        self.log.info("An explicit sighash byte (SIGHASH_ALL) also works")
        self.utxo = CTxOut(tx.vout[0].nValue, self.spk)
        self.outpoint = COutPoint(int(txid, 16), 0)
        tx2 = self.spending_tx()
        self.sign(tx2, SIGHASH_ALL)
        assert_equal(len(tx2.wit.vtxinwit[0].scriptWitness.stack[0]), SIG_SIZE + 1)
        txid2 = node.sendrawtransaction(tx2.serialize().hex())
        block2 = self.generate(node, 1)[0]
        assert txid2 in node.getblock(block2)["tx"]

    def spending_tx(self):
        tx = CTransaction()
        tx.vin = [CTxIn(self.outpoint)]
        tx.vout = [CTxOut(self.utxo.nValue - 20_000, self.spk), CTxOut(0, CScript([OP_RETURN, b"btcq"]))]
        return tx

    def sign(self, tx, hash_type, context=MLDSA_CONTEXT, tag=MLDSA_SIGHASH_TAG):
        sighash = TaggedHash(tag, TaprootSignatureMsg(tx, [self.utxo], hash_type, 0))
        sig = self.mldsa.sign(self.sk, sighash, ctx=context)
        if hash_type != SIGHASH_DEFAULT:
            sig += bytes([hash_type])
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, self.pk]

    def tampered(self, tx, change):
        bad = CTransaction(tx)
        bad.wit.vtxinwit[0].scriptWitness.stack = change(list(tx.wit.vtxinwit[0].scriptWitness.stack))
        return bad

    def check_rejected(self, tx, reason):
        result = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert not result["allowed"]
        assert reason in result["reject-details"], result
        assert_raises_rpc_error(-26, reason, self.nodes[0].sendrawtransaction, tx.serialize().hex())


if __name__ == "__main__":
    P2MLDSATest(__file__).main()
