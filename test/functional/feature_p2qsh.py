#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test P2QSH (witness v3): post-quantum scripts with ML-DSA-65 signature checks.

Funds P2QSH outputs on a chain that enforces the post-quantum output rule
(-test=pqonly), then spends them:
- a 2-of-3 ML-DSA multisig (OP_CHECKSIG / OP_CHECKSIGADD),
- a hash time-locked contract (HTLC), as used by atomic swaps: the claim path
  with the preimage, and the refund path after the lock time,
and checks that wrong spends are rejected. Signatures are made by an
independent implementation (dilithium-py). See doc/btcq/p2qsh.md.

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
    OP_2DUP,
    OP_3,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_IF,
    OP_NUMEQUAL,
    OP_RETURN,
    OP_SHA256,
    SIGHASH_DEFAULT,
    TaprootSignatureMsg,
)
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal

MLDSA_CONTEXT = b"BTCQ/P2MLDSA/v0"
MLDSA_SIGHASH_TAG = "BTCQ/MLDSASighash"
FEE = 50_000


def p2qsh(script):
    return CScript([OP_3, hashlib.sha256(script).digest()])


class P2QSHTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=pqonly"]]

    def skip_test_if_missing_module(self):
        try:
            import dilithium_py  # noqa: F401
        except ImportError:
            raise SkipTest("dilithium-py is not installed")

    def run_test(self):
        from dilithium_py.ml_dsa import ML_DSA_65
        self.mldsa = ML_DSA_65
        node = self.nodes[0]
        keys = [ML_DSA_65._keygen_internal(hashlib.sha256(b"btcq p2qsh key %d" % i).digest()) for i in range(4)]
        (self.pk_a, self.sk_a), (self.pk_b, self.sk_b), (self.pk_c, self.sk_c), (self.pk_f, self.sk_f) = keys

        self.log.info("Mine coins to a P2MLDSA key")
        self.funding_spk = CScript([OP_2, hashlib.sha256(self.pk_f).digest()])
        self.mine_address = program_to_witness(2, hashlib.sha256(self.pk_f).digest())
        hashes = self.generatetoaddress(node, 101, self.mine_address)
        coinbase = node.getblock(hashes[0], 2)["tx"][0]
        coin = (COutPoint(int(coinbase["txid"], 16), 0), CTxOut(int(coinbase["vout"][0]["value"] * COIN), self.funding_spk))

        self.log.info("P2QSH addresses are bech32m witness v3")
        self.multisig = CScript([self.pk_a, OP_CHECKSIG, self.pk_b, OP_CHECKSIGADD, self.pk_c, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL])
        self.preimage = b"btcq atomic swap secret".ljust(32, b"\x00")
        self.locktime = 200
        self.htlc = CScript([OP_IF, OP_SHA256, hashlib.sha256(self.preimage).digest(), OP_EQUALVERIFY, self.pk_b, OP_CHECKSIG,
                             OP_ELSE, self.locktime, OP_CHECKLOCKTIMEVERIFY, OP_DROP, self.pk_a, OP_CHECKSIG, OP_ENDIF])
        self.dup_checks = CScript([OP_2DUP, OP_CHECKSIGVERIFY, OP_2DUP, OP_CHECKSIGVERIFY, OP_CHECKSIG])
        self.old_multisig = CScript([OP_2, self.pk_a, self.pk_b, OP_2, OP_CHECKMULTISIG])
        # Key in the witness, checked by hash: hashes and copies a 1,952-byte element, within budget.
        self.key_by_hash = CScript([OP_DUP, OP_SHA256, hashlib.sha256(self.pk_a).digest(), OP_EQUALVERIFY, OP_CHECKSIG])
        # Hashes a 4,000-byte witness item over and over: must run out of budget.
        self.hash_loop = CScript([OP_DUP, OP_SHA256, OP_DROP] * 3000 + [OP_DROP, OP_2])
        address = program_to_witness(3, hashlib.sha256(self.multisig).digest())
        assert address.startswith("bcrt1r")
        info = node.validateaddress(address)
        assert info["isvalid"]
        assert_equal(info["witness_version"], 3)
        assert_equal(node.decodescript(p2qsh(self.multisig).hex())["type"], "witness_v3_qscripthash")

        self.log.info("A post-quantum-only chain accepts P2QSH outputs")
        scripts = [self.multisig, self.multisig, self.htlc, self.htlc, self.dup_checks, self.old_multisig, self.key_by_hash, self.hash_loop]
        fund = CTransaction()
        fund.vin = [CTxIn(coin[0])]
        each = (coin[1].nValue - FEE) // len(scripts)
        fund.vout = [CTxOut(each, p2qsh(s)) for s in scripts]
        self.sign_key_spend(fund, [coin[1]], self.sk_f, self.pk_f)
        fund_txid = node.sendrawtransaction(fund.serialize().hex())
        self.generatetoaddress(node, 1, self.mine_address)
        utxos = [(COutPoint(int(fund_txid, 16), i), fund.vout[i]) for i in range(len(scripts))]

        self.log.info("2-of-3 multisig: two valid signatures (keys A and C) spend it")
        tx = self.spend(utxos[0])
        self.set_witness(tx, utxos[0], self.multisig, lambda sh: [self.sig(self.sk_c, sh), b"", self.sig(self.sk_a, sh)])
        self.log.info(f"2-of-3 spend: {tx.get_vsize()} vbytes")
        self.accept(tx)

        self.log.info("2-of-3 multisig: one signature is not enough, a bad one fails the script")
        tx = self.spend(utxos[1])
        self.set_witness(tx, utxos[1], self.multisig, lambda sh: [b"", b"", self.sig(self.sk_a, sh)])
        self.check_rejected(tx, "Script evaluated without error but finished with a false/empty top stack element")
        self.set_witness(tx, utxos[1], self.multisig, lambda sh: [self.sig(self.sk_c, sh), b"", self.sig(self.sk_b, sh)])
        self.check_rejected(tx, "Invalid ML-DSA signature")
        self.set_witness(tx, utxos[1], self.multisig, lambda sh: [self.sig(self.sk_c, sh), b"", self.sig(self.sk_a, sh, tag="TapSighash")])
        self.check_rejected(tx, "Invalid ML-DSA signature")

        self.log.info("HTLC: the claim path needs the right preimage and B's signature")
        tx = self.spend(utxos[2])
        self.set_witness(tx, utxos[2], self.htlc, lambda sh: [self.sig(self.sk_b, sh), b"wrong preimage", b"\x01"])
        self.check_rejected(tx, "Script failed an OP_EQUALVERIFY operation")
        self.set_witness(tx, utxos[2], self.htlc, lambda sh: [self.sig(self.sk_a, sh), self.preimage, b"\x01"])
        self.check_rejected(tx, "Invalid ML-DSA signature")
        self.set_witness(tx, utxos[2], self.htlc, lambda sh: [self.sig(self.sk_b, sh), self.preimage, b"\x01"])
        self.accept(tx)

        self.log.info("HTLC: the refund path works only after the lock time")
        tx = self.spend(utxos[3], locktime=self.locktime)
        self.set_witness(tx, utxos[3], self.htlc, lambda sh: [self.sig(self.sk_a, sh), b""])
        assert node.getblockcount() < self.locktime
        self.check_rejected(tx, "non-final")
        self.generatetoaddress(node, self.locktime - node.getblockcount(), self.mine_address)
        self.accept(tx)

        self.log.info("Each ML-DSA check must be paid for by witness bytes")
        tx = self.spend(utxos[4])
        self.set_witness(tx, utxos[4], self.dup_checks, lambda sh: [self.sig(self.sk_a, sh), self.pk_a])
        self.check_rejected(tx, "Too many ML-DSA signature checks")

        self.log.info("OP_CHECKMULTISIG is disabled in P2QSH scripts")
        tx = self.spend(utxos[5])
        self.set_witness(tx, utxos[5], self.old_multisig, lambda sh: [b"", self.sig(self.sk_a, sh), self.sig(self.sk_b, sh)])
        self.check_rejected(tx, "OP_CHECKMULTISIG(VERIFY) is not available in P2QSH scripts")

        self.log.info("A key in the witness, checked by its hash, fits in the budget")
        tx = self.spend(utxos[6])
        self.set_witness(tx, utxos[6], self.key_by_hash, lambda sh: [self.sig(self.sk_a, sh), self.pk_a])
        self.accept(tx)

        self.log.info("Hashing or copying large elements is paid from the budget too")
        tx = self.spend(utxos[7])
        self.set_witness(tx, utxos[7], self.hash_loop, lambda sh: [b"\x01" * 4000])
        self.check_rejected(tx, "Too many ML-DSA signature checks (or hashes and copies of large elements)")
        # The same script with a 520-byte item costs nothing extra (as in tapscript).
        self.set_witness(tx, utxos[7], self.hash_loop, lambda sh: [b"\x01" * 520])
        self.accept(tx)

    def spend(self, utxo, locktime=0):
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0], nSequence=0xfffffffe)]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.funding_spk), CTxOut(0, CScript([OP_RETURN, b"btcq p2qsh"]))]
        tx.nLockTime = locktime
        return tx

    def sighash(self, tx, spent, script, tag=MLDSA_SIGHASH_TAG):
        # BIP342-style message; the leaf hash is replaced by the script's SHA256.
        msg = TaprootSignatureMsg(tx, [spent], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=script, codeseparator_pos=0xffffffff)
        msg = msg[:-37] + hashlib.sha256(script).digest() + msg[-5:]
        return TaggedHash(tag, msg)

    def sig(self, sk, sighash, tag=MLDSA_SIGHASH_TAG):
        msg = self._msgs[tag]
        return self.mldsa.sign(sk, msg, ctx=MLDSA_CONTEXT)

    def set_witness(self, tx, utxo, script, items):
        self._msgs = {t: self.sighash(tx, utxo[1], script, tag=t) for t in (MLDSA_SIGHASH_TAG, "TapSighash")}
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = items(None) + [bytes(script)]

    def sign_key_spend(self, tx, spent, sk, pk):
        sighash = TaggedHash(MLDSA_SIGHASH_TAG, TaprootSignatureMsg(tx, spent, SIGHASH_DEFAULT, 0))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [self.mldsa.sign(sk, sighash, ctx=MLDSA_CONTEXT), pk]

    def accept(self, tx):
        node = self.nodes[0]
        txid = node.sendrawtransaction(tx.serialize().hex())
        block = self.generatetoaddress(node, 1, self.mine_address)[0]
        assert txid in node.getblock(block)["tx"]

    def check_rejected(self, tx, reason):
        result = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert not result["allowed"]
        assert reason in result["reject-details"] or reason in result.get("reject-reason", ""), result


if __name__ == "__main__":
    P2QSHTest(__file__).main()
