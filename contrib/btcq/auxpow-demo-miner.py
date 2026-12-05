#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Merge-mine BTCQ blocks with a stand-in parent block, to demonstrate AuxPoW.

A real pool commits the hash from createauxblock in its Bitcoin coinbase and calls
submitauxblock when one of its shares meets the BTCQ target. This script does the same
with a parent block it makes up itself (CPU only, so only for test networks), in the
exact format a Bitcoin pool would send. See doc/btcq/merged-mining.md.

Usage: auxpow-demo-miner.py --rpc http://user:pass@127.0.0.1:17332 --address tbtcq1z... [--blocks N]
"""
import argparse
import base64
import hashlib
import json
import os
import struct
import time
import urllib.request
from urllib.parse import urlparse

MM_HEADER = b"\xfa\xbemm"


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


class Rpc:
    def __init__(self, url):
        u = urlparse(url)
        self.url = f"{u.scheme}://{u.hostname}:{u.port}{u.path}"
        self.auth = base64.b64encode(f"{u.username}:{u.password}".encode()).decode()

    def __call__(self, method, *params):
        req = urllib.request.Request(self.url, json.dumps({"id": 1, "method": method, "params": list(params)}).encode(),
                                     {"Authorization": "Basic " + self.auth, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            res = json.load(r)
        if res.get("error"):
            raise RuntimeError(res["error"])
        return res["result"]


def parent_coinbase(aux_hash_hex):
    """A parent coinbase as a pool would build it: height, merged-mining commitment, extranonce."""
    script = (b"\x03\x00\x00\x00" + MM_HEADER + bytes.fromhex(aux_hash_hex)
              + struct.pack("<II", 1, 0) + os.urandom(8) + b"/BTCQ auxpow demo/")
    tx = struct.pack("<i", 2) + compact_size(1)
    tx += b"\x00" * 32 + struct.pack("<I", 0xffffffff) + compact_size(len(script)) + script + struct.pack("<I", 0xffffffff)
    out_script = b"\x6a\x04demo"
    tx += compact_size(1) + struct.pack("<q", 0) + compact_size(len(out_script)) + out_script
    tx += struct.pack("<I", 0)
    return tx


def mine_one(rpc, address):
    aux = rpc("createauxblock", address)
    target = int(aux["target"], 16)
    coinbase = parent_coinbase(aux["hash"])
    txid = dsha(coinbase)
    prefix = struct.pack("<i", 0x20000000) + os.urandom(32) + txid + struct.pack("<II", int(time.time()), 0x1d00ffff)
    started = time.time()
    for nonce in range(1 << 32):
        header = prefix + struct.pack("<I", nonce)
        if int.from_bytes(dsha(header), "little") <= target:
            break
        if nonce % 200000 == 0 and nonce and (time.time() - started > 300 or rpc("getbestblockhash") != aux["previousblockhash"]):
            return None  # the tip moved or the template is old: take a fresh one
    auxpow = (coinbase + b"\x00" * 32 + compact_size(0) + struct.pack("<i", 0)
              + compact_size(0) + struct.pack("<i", 0) + header)
    if rpc("submitauxblock", aux["hash"], auxpow.hex()):
        return aux
    return None


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rpc", default=os.environ.get("BTCQ_RPC"), required="BTCQ_RPC" not in os.environ)
    p.add_argument("--address", required=True)
    p.add_argument("--blocks", type=int, default=1)
    args = p.parse_args()
    rpc = Rpc(args.rpc)
    found = 0
    while found < args.blocks:
        aux = mine_one(rpc, args.address)
        if aux:
            found += 1
            print(f"merge-mined block {aux['height']} {aux['hash']}", flush=True)


if __name__ == "__main__":
    main()
