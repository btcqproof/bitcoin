#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
BTCQ: recompute the network-magic-dependent outputs of the BIP324 packet test vectors in
src/test/bip324_tests.cpp (garbage terminators, session id, ciphertext) for another network
magic, using the Python BIP324 implementation of the functional test framework.

The BIP's own vectors use Bitcoin's mainnet magic (f9beb4d9), which this script reproduces;
bip324_tests.cpp uses BTCQ's mainnet magic:

    ./gen_bip324_btcq_vectors.py b7c3e1d5 --write

Slow (pure Python ChaCha20): a few minutes.
'''

import os
import re
import sys

sys.path.append(os.path.join(os.path.dirname(__file__), '../../test/functional'))

from test_framework.messages import MAGIC_BYTES  # noqa: E402
from test_framework.v2_p2p import EncryptedP2PState  # noqa: E402

PATH = os.path.join(os.path.dirname(__file__), '../../src/test/bip324_tests.cpp')


def main():
    MAGIC_BYTES['custom'] = bytes.fromhex(sys.argv[1])
    src = open(PATH, encoding='utf8').read()
    calls = re.findall(r'    TestBIP324PacketVector\(\n        (.*?)\);', src, re.S)
    for call in calls:
        args = [a.strip() for a in call.split(',\n')]

        def h(i):
            return bytes.fromhex(args[i].strip('"'))
        initiating = args[4] == 'true'
        state = EncryptedP2PState(initiating=initiating, net='custom')
        state.initialize_v2_transport(EncryptedP2PState.v2_ecdh(h(1), h(3), h(2), initiating))
        for _ in range(int(args[0])):
            state.v2_enc_packet(b'', ignore=True)
        ciphertext = state.v2_enc_packet(h(5) * int(args[6]), aad=h(7), ignore=args[8] == 'true')
        new = list(args)
        new[9] = '"%s"' % state.peer['send_garbage_terminator'].hex()
        new[10] = '"%s"' % state.peer['recv_garbage_terminator'].hex()
        new[11] = '"%s"' % state.peer['session_id'].hex()
        if args[12] != '""':
            new[12] = '"%s"' % ciphertext.hex()
        else:
            new[13] = '"%s"' % ciphertext[-len(h(13)):].hex()
        print('vector unchanged' if new == args else 'vector changed')
        src = src.replace(call, ',\n        '.join(new), 1)
    if '--write' in sys.argv:
        open(PATH, 'w', encoding='utf8').write(src)


if __name__ == '__main__':
    main()
