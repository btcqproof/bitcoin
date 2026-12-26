#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that an encrypted wallet does not store the public key of an mldsa() descriptor's secret.

All ML-DSA-65 keys of an mldsa(KEY/*) descriptor are derived from the secp256k1 secret KEY.
Its public key would let a quantum computer recover KEY, so an encrypted wallet stores the
encrypted secret under a record public key derived from KEY by a hash instead.

- A new encrypted wallet, a wallet encrypted with encryptwallet, and an mldsa() key imported
  into an encrypted wallet: the file holds neither the secret nor its public key.
- The wallet still unlocks, derives the same addresses, signs, and exports the same descriptors
  after a reload; a wrong passphrase is still refused.
"""
from pathlib import Path

from test_framework.address import base58_to_byte
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

PASSPHRASE = "keyrecord"


class WalletMLDSAKeyRecordTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def wallet_file(self, name):
        return Path(self.nodes[0].wallets_path) / name / "wallet.dat"

    def mldsa_secrets(self, w):
        """The secrets (and their public keys) of the wallet's mldsa(KEY/*) descriptors."""
        out = []
        for d in w.listdescriptors(True)["descriptors"]:
            desc = d["desc"]
            if not desc.startswith("mldsa("):
                continue
            wif = desc[len("mldsa("):].split("/")[0]
            payload, _ = base58_to_byte(wif)
            secret = payload[:32]
            key = ECKey()
            key.set(secret, True)
            out.append((secret, key.get_pubkey().get_bytes()))
        assert len(out) > 0
        return out

    def check_file(self, name, w):
        """Unload the wallet, check its file, load it again; return the reloaded wallet."""
        w.walletpassphrase(PASSPHRASE, 60)
        secrets = self.mldsa_secrets(w)
        descriptors = w.listdescriptors(True)["descriptors"]
        w.walletlock()
        self.nodes[0].unloadwallet(name)
        data = self.wallet_file(name).read_bytes()
        for secret, pubkey in secrets:
            assert secret not in data, "secret in the wallet file"
            assert pubkey not in data, "public key of an mldsa() secret in the wallet file"
        self.nodes[0].loadwallet(name)
        w = self.nodes[0].get_wallet_rpc(name)
        assert_raises_rpc_error(-14, "The wallet passphrase entered was incorrect", w.walletpassphrase, "wrong", 60)
        w.walletpassphrase(PASSPHRASE, 60)
        assert_equal(w.listdescriptors(True)["descriptors"], descriptors)
        return w

    def spend(self, w):
        """Fund an mldsa address of w and spend from it (needs the decrypted secret)."""
        funder = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        addr = w.getnewaddress(address_type="mldsa")
        funder.sendtoaddress(addr, 1)
        self.generate(self.nodes[0], 1)
        w.sendtoaddress(funder.getnewaddress(address_type="mldsa"), 0.5)
        self.generate(self.nodes[0], 1)
        assert w.getbalance() < 0.5

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 101)

        self.log.info("A new encrypted wallet stores the mldsa() secret under its record public key")
        node.createwallet(wallet_name="new", passphrase=PASSPHRASE)
        w = self.check_file("new", node.get_wallet_rpc("new"))
        self.spend(w)
        w.walletlock()

        self.log.info("encryptwallet rewrites the mldsa() secret under its record public key")
        node.createwallet(wallet_name="enc")
        w = node.get_wallet_rpc("enc")
        addrs = [w.getnewaddress(address_type="mldsa") for _ in range(3)]
        w.encryptwallet(PASSPHRASE)
        w = self.check_file("enc", w)
        node.unloadwallet("enc")
        node.loadwallet("enc")
        w = node.get_wallet_rpc("enc")
        w.walletpassphrase(PASSPHRASE, 60)
        for a in addrs:
            assert w.getaddressinfo(a)["ismine"]
        self.spend(w)

        self.log.info("An mldsa() key imported into an encrypted wallet is stored the same way")
        src = node.get_wallet_rpc("new")
        src.walletpassphrase(PASSPHRASE, 60)
        mldsa = [d for d in src.listdescriptors(True)["descriptors"] if d["desc"].startswith("mldsa(")]
        node.createwallet(wallet_name="imp", blank=True, passphrase=PASSPHRASE)
        w = node.get_wallet_rpc("imp")
        w.walletpassphrase(PASSPHRASE, 60)
        res = w.importdescriptors([{"desc": d["desc"], "timestamp": 0, "active": d["active"], "internal": d["internal"],
                                    "range": d["range"]} for d in mldsa])
        assert all(r["success"] for r in res)
        for a in [r["address"] for r in src.listreceivedbyaddress(0, True)]:
            assert w.getaddressinfo(a)["ismine"]
        self.check_file("imp", w)


if __name__ == '__main__':
    WalletMLDSAKeyRecordTest(__file__).main()
