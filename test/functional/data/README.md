# Various test vectors

## mainnet_alt.json

BTCQ: an alternate BTCQ mainnet chain of two blocks, used by `mining_mainnet.py`.
BTCQ adjusts the difficulty at every block (ASERT), so two blocks 2 minutes apart, faster
than the 10 minute target, are enough to see the difficulty rise. Bitcoin's version of this
file held a full retarget period of 2016 blocks.

Each block has a single coinbase transaction that pays to a P2MLDSA output (mainnet only
allows P2MLDSA and OP_RETURN outputs), so each block is deterministic except for its version,
timestamp and nonce, which are stored in `mainnet_alt.json` and used to reconstruct the chain
without having to redo the proof of work.

The file was generated with `contrib/testgen/gen_mainnet_alt.py`, which grinds each
header with `bitcoin-util grind`:

```sh
cd contrib/testgen
./gen_mainnet_alt.py ../../build/bin/bitcoin-util > ../../test/functional/data/mainnet_alt.json
```
