#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
BTCQ: generate test/functional/data/mainnet_alt.json, the alternate BTCQ mainnet chain
used by test/functional/mining_mainnet.py. See test/functional/data/README.md.

    ./gen_mainnet_alt.py /path/to/bitcoin-util > ../../test/functional/data/mainnet_alt.json

The proof of work is ground with `bitcoin-util grind` (all CPU threads; limit them with
taskset). Each block at difficulty 1 takes about 2^32 hashes.
'''

import json
import os
import subprocess
import sys

sys.path.append(os.path.join(os.path.dirname(__file__), '../../test/functional'))

from test_framework.blocktools import create_coinbase  # noqa: E402
from test_framework.messages import CBlock, CBlockHeader, from_hex  # noqa: E402
from test_framework.script import CScript  # noqa: E402

GENESIS_HASH = "00000000399194fc6cbdf60ecb909cb7c20f4757380a876db33974910cd6fb82"
GENESIS_TIME = 1796428800
SPACING = 120  # seconds between blocks, faster than the 600 second target
COINBASE_SCRIPT_PUBKEY = "5220" + "11" * 32  # as in mining_mainnet.py
BITS = [0x1d00ffff, 0x1d00ff04]  # as expected by mining_mainnet.py


def main():
    util = sys.argv[1]
    prev_hash = GENESIS_HASH
    data = {'versions': [], 'timestamps': [], 'bits': [], 'nonces': []}
    for height, bits in enumerate(BITS, start=1):
        ntime = GENESIS_TIME + height * SPACING
        # The targets depend on the timestamps: when no nonce works, change the version instead
        # (BIP9 bits 16 and up; never the AuxPoW bit 0x100).
        version = 0x20000000
        while True:
            block = CBlock()
            block.nVersion = version
            block.hashPrevBlock = int(prev_hash, 16)
            block.nTime = ntime
            block.nBits = bits
            block.nNonce = 0
            block.vtx = [create_coinbase(height=height, script_pubkey=CScript(bytes.fromhex(COINBASE_SCRIPT_PUBKEY)), halving_period=210000)]
            block.hashMerkleRoot = block.calc_merkle_root()
            header_hex = CBlockHeader(block).serialize().hex()
            res = subprocess.run([util, 'grind', header_hex], capture_output=True, text=True)
            if res.returncode == 0:
                break
            print(f"height {height}: no nonce for version {version:#x}, trying the next one", file=sys.stderr)
            version += 1 << 16
        header = from_hex(CBlockHeader(), res.stdout.strip())
        print(f"height {height}: version {version:#x} time {ntime} nonce {header.nNonce} hash {header.hash_hex}", file=sys.stderr)
        data['versions'].append(version)
        data['timestamps'].append(ntime)
        data['bits'].append(bits)
        data['nonces'].append(header.nNonce)
        prev_hash = header.hash_hex
    json.dump(data, sys.stdout, indent=4)
    sys.stdout.write('\n')


if __name__ == '__main__':
    main()
