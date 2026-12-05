#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet with P2MLDSA (ML-DSA-65) addresses.

- New wallets get mldsa() descriptors; getnewaddress with "mldsa" gives a bcrt1z address.
- Coins sent to it are spent with an ML-DSA-65 signature made by the wallet.
- Fee estimation matches the real size of the signed transaction.
- Addresses survive a restart, encryption works, PSBT works, and a descriptor
  backup restores the coins in another wallet.
- With -test=pqonly (the BTCQ mainnet rule), mldsa is the default address and
  change type, and payments to other output types are rejected.
See doc/btcq/p2mldsa.md.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

SIG_SIZE = 3309
PUBKEY_SIZE = 1952
FEE_RATE = 10  # sat/vB


class WalletP2MLDSATest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[], ["-test=pqonly"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # Node 1 enforces the post-quantum-only rule, so it would reject node 0's blocks: keep them apart.
        self.setup_nodes()

    def run_test(self):
        self.test_addresses_and_spending()
        self.test_restart()
        self.test_encrypted_wallet()
        self.test_psbt()
        self.test_backup_and_import()
        self.test_pq_only()

    def check_mldsa_spend(self, node, txid):
        tx = node.getrawtransaction(txid, True)
        for vin in tx["vin"]:
            witness = vin["txinwitness"]
            assert_equal(len(witness), 2)
            assert_equal(len(bytes.fromhex(witness[0])), SIG_SIZE)
            assert_equal(len(bytes.fromhex(witness[1])), PUBKEY_SIZE)
        return tx

    def test_addresses_and_spending(self):
        node = self.nodes[0]
        self.log.info("New wallets have mldsa() descriptors and bcrt1z addresses")
        node.createwallet("w")
        w = node.get_wallet_rpc("w")
        descs = [d["desc"] for d in w.listdescriptors()["descriptors"] if d["desc"].startswith("mldsa(")]
        assert_equal(len(descs), 2)  # receive and change
        address = w.getnewaddress("", "mldsa")
        assert address.startswith("bcrt1z")
        info = w.getaddressinfo(address)
        assert info["ismine"] and info["solvable"]
        assert_equal(info["witness_version"], 2)
        assert info["desc"].startswith("mldsa("), info["desc"]
        assert_equal(node.decodescript(info["scriptPubKey"])["type"], "witness_v2_mldsa")
        assert address != w.getnewaddress("", "mldsa")
        assert w.getrawchangeaddress("mldsa").startswith("bcrt1z")

        self.log.info("Mine to the address and spend with an ML-DSA signature")
        self.generatetoaddress(node, 101, address, sync_fun=self.no_op)
        assert_equal(w.getbalance(), 50)
        dest = w.getnewaddress("", "mldsa")
        txid = w.sendtoaddress(address=dest, amount=10, fee_rate=FEE_RATE)
        tx = self.check_mldsa_spend(node, txid)
        types = sorted(o["scriptPubKey"]["type"] for o in tx["vout"])
        assert_equal(types, ["witness_v2_mldsa", "witness_v2_mldsa"])  # payment and change
        self.log.info(f"Wallet spend: {tx['weight']} WU, {tx['vsize']} vbytes")

        self.log.info("The fee matches the size of the signed transaction")
        fee_sat = -w.gettransaction(txid)["fee"] * 100_000_000
        assert_greater_than_or_equal(fee_sat, FEE_RATE * tx["vsize"])
        assert fee_sat <= FEE_RATE * tx["vsize"] * Decimal("1.01"), (fee_sat, tx["vsize"])

        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.gettxout(txid, 0)["confirmations"], 1)
        self.w_address = address

    def test_restart(self):
        self.log.info("Addresses and coins are still known after a restart")
        node = self.nodes[0]
        balance = node.get_wallet_rpc("w").getbalance()
        self.restart_node(0)
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        assert_equal(w.getbalance(), balance)
        assert w.getaddressinfo(self.w_address)["ismine"]
        txid = w.sendtoaddress(w.getnewaddress("", "mldsa"), 1)
        self.check_mldsa_spend(node, txid)
        self.generate(node, 1, sync_fun=self.no_op)

    def test_encrypted_wallet(self):
        self.log.info("An encrypted wallet signs only when unlocked")
        node = self.nodes[0]
        node.createwallet(wallet_name="enc", passphrase="pass")
        enc = node.get_wallet_rpc("enc")
        w = node.get_wallet_rpc("w")
        w.sendtoaddress(enc.getnewaddress("", "mldsa"), 5)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_raises_rpc_error(-13, "walletpassphrase", enc.sendtoaddress, w.getnewaddress("", "mldsa"), 1)
        enc.walletpassphrase("pass", 60)
        txid = enc.sendtoaddress(w.getnewaddress("", "mldsa"), 1)
        self.check_mldsa_spend(node, txid)
        enc.walletlock()
        self.generate(node, 1, sync_fun=self.no_op)

    def test_psbt(self):
        self.log.info("PSBT: fund, sign and finalize")
        node = self.nodes[0]
        w = node.get_wallet_rpc("w")
        psbt = w.walletcreatefundedpsbt([], [{w.getnewaddress("", "mldsa"): 2}], 0, {"fee_rate": FEE_RATE})["psbt"]
        signed = w.walletprocesspsbt(psbt)
        assert signed["complete"]
        txid = node.sendrawtransaction(signed["hex"])
        self.check_mldsa_spend(node, txid)
        self.generate(node, 1, sync_fun=self.no_op)

    def test_backup_and_import(self):
        self.log.info("A descriptor backup restores the coins in another wallet")
        node = self.nodes[0]
        w = node.get_wallet_rpc("w")
        private = [d for d in w.listdescriptors(True)["descriptors"] if d["desc"].startswith("mldsa(")]
        assert_equal(len(private), 2)
        node.createwallet(wallet_name="restored", blank=True)
        restored = node.get_wallet_rpc("restored")
        result = restored.importdescriptors([
            {"desc": d["desc"], "timestamp": 0, "active": True, "internal": d["internal"], "range": [0, 20]}
            for d in private
        ])
        assert all(r["success"] for r in result), result
        assert_equal(restored.getbalance(), w.getbalance())
        assert restored.getaddressinfo(self.w_address)["ismine"]
        txid = restored.sendtoaddress(w.getnewaddress("", "mldsa"), 3)
        self.check_mldsa_spend(node, txid)
        self.generate(node, 1, sync_fun=self.no_op)

        self.log.info("The public descriptor shows only a key hash, and cannot derive addresses")
        public = [d["desc"] for d in w.listdescriptors()["descriptors"] if d["desc"].startswith("mldsa(")][0]
        key_id = public[len("mldsa("):public.index("/")]
        assert_equal(len(key_id), 40)
        node.createwallet(wallet_name="watch", disable_private_keys=True, blank=True)
        result = node.get_wallet_rpc("watch").importdescriptors([{"desc": public, "timestamp": "now", "range": [0, 5]}])
        assert not result[0]["success"]

    def test_pq_only(self):
        self.log.info("With the mainnet rule (-test=pqonly), wallets have only mldsa addresses and pay only those")
        node = self.nodes[1]
        node.createwallet("pq")
        pq = node.get_wallet_rpc("pq")
        descs = [d["desc"] for d in pq.listdescriptors()["descriptors"]]
        assert_equal(len(descs), 2)  # only mldsa(), receive and change: other types could never receive coins
        assert all(d.startswith("mldsa(") for d in descs), descs
        assert_raises_rpc_error(-12, "No bech32 addresses available", pq.getnewaddress, "", "bech32")
        assert_raises_rpc_error(-8, "Only mldsa descriptors can be created", pq.createwalletdescriptor, "bech32")
        address = pq.getnewaddress()
        assert address.startswith("bcrt1z"), address
        self.generatetoaddress(node, 101, address, sync_fun=self.no_op)
        txid = pq.sendtoaddress(pq.getnewaddress(), 7)
        tx = self.check_mldsa_spend(node, txid)
        assert all(o["scriptPubKey"]["type"] == "witness_v2_mldsa" for o in tx["vout"])
        self.generatetoaddress(node, 1, address, sync_fun=self.no_op)
        assert_equal(node.gettxout(txid, 0)["confirmations"], 1)
        assert_raises_rpc_error(-1, "bad-txns-non-pq-output", self.generate, node, 1, sync_fun=self.no_op)
        assert_raises_rpc_error(-6, "only P2MLDSA (post-quantum) addresses can", pq.sendtoaddress, self.nodes[0].get_wallet_rpc("w").getnewaddress("", "bech32"), 1)
        self.restart_node(1, extra_args=["-test=pqonly", "-changetype=bech32"])
        node = self.nodes[1]
        node.loadwallet("pq")
        pq = node.get_wallet_rpc("pq")
        txid = pq.sendtoaddress(pq.getnewaddress(), 1)
        assert all(o["scriptPubKey"]["type"] == "witness_v2_mldsa" for o in node.getrawtransaction(txid, True)["vout"])


if __name__ == "__main__":
    WalletP2MLDSATest(__file__).main()
