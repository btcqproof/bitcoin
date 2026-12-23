# Merged mining (AuxPoW)

BTCQ blocks can be mined in two ways, on every network:

- **Directly**, as in Bitcoin: the hash of the 80-byte BTCQ header meets the target.
- **Merge-mined**: a block of another SHA-256d chain (the *parent*, for example Bitcoin)
  commits to the BTCQ block hash in its coinbase. The BTCQ block is valid if the parent
  header's hash meets the BTCQ target. The parent block does not need to meet its own
  chain's target, so every share a Bitcoin pool finds can be checked against BTCQ's.

A Bitcoin pool that merge-mines BTCQ keeps mining Bitcoin as before, at no extra hash
cost. An attacker then has to compete with all the hash power that merge-mines BTCQ.

The format is the one Namecoin has used since 2011, so existing merged-mining software
(for example pools that already merge-mine Namecoin, Syscoin or Elastos) works with
`createauxblock` / `submitauxblock` unchanged; only the chain ID differs.

## Format

A merge-mined block sets bit 8 of `nVersion` (`0x100`, `CBlockHeader::VERSION_AUXPOW`)
and is followed, in the header serialization (blocks, `headers`, compact blocks), by:

| Field | Type | Meaning |
|---|---|---|
| coinbaseTx | transaction (no witness) | coinbase of the parent block |
| hashBlock | uint256 | unused (zero) |
| vMerkleBranch | vector&lt;uint256&gt; | branch from the coinbase txid to the parent Merkle root |
| nIndex | int32 | 0 |
| vChainMerkleBranch | vector&lt;uint256&gt; | branch from the BTCQ block hash to the merged-mining root |
| nChainIndex | int32 | slot of BTCQ in the merged-mining tree |
| parentBlock | 80-byte header | parent block header |

The block hash is always the double SHA-256 of the 80-byte BTCQ header: the AuxPoW is not
part of it. Bit 8 is set before the parent commits to the hash.

The parent coinbase's scriptSig must contain `fa be 6d 6d` ("\xfa\xbemm"), immediately
followed by the merged-mining root (byte-reversed), the tree size (`2^h`, 4 bytes little
endian) and a nonce (4 bytes). The marker is required: Namecoin's legacy format without it
is not accepted. `nChainIndex` must equal Namecoin's pseudo-random slot for the nonce and
the chain ID, so that one parent block can merge-mine several chains.

| Parameter | Value |
|---|---|
| Chain ID | `0x7333` (29491) |
| Version bit | `0x100` |
| Maximum AuxPoW size | 7,500 bytes (`MAX_AUXPOW_SIZE`) |
| Branch length | at most 30 |

The size limit keeps a full `headers` message (2,000 headers) under the 16 MB message
limit. A Bitcoin coinbase is normally well under 1 kB.

## RPCs for pools

```
createauxblock <address>
  -> {"hash", "chainid", "previousblockhash", "coinbasevalue", "bits", "height", "target", "_target"}
submitauxblock <hash> <auxpow hex>
  -> true if the block was accepted
```

- The block reward goes to `<address>`; on networks where outputs must be post-quantum, it
  must be a P2MLDSA address (`btcq1z…`, `tbtcq1z…`).
- Calling `createauxblock` again with the same address within 30 seconds returns the same
  block, so pools can poll it often. Templates are dropped when the tip changes; a stale
  hash is refused by `submitauxblock`.
- Templates leave 30,000 WU free for the AuxPoW.
- `getblocktemplate` and `submitblock` still work for direct mining.

## Security notes

- Merged mining only adds security if pools that control a real share of Bitcoin's hash
  power take part.
- Those pools could in turn attack BTCQ at little cost; in practice they would risk their
  standing on Bitcoin. Keep the other protections: ASERT difficulty and `-maxreorgdepth`
  (see [chain-security.md](chain-security.md)).
- A parent block is not checked against its own chain's rules: only its header hash and the
  commitment matter, as in Namecoin.
- A BTCQ block can never be a parent: the coinbase scriptSig of a BTCQ block must not contain
  the `fabemm` marker (`bad-cb-auxpow-commitment`). Otherwise one solved header could make two
  blocks valid, a merge-mined block and its own child. Namecoin refuses such parents by their
  chain ID; BTCQ headers carry no chain ID, so the rule is on the coinbase.

## Trying it

`contrib/btcq/auxpow-demo-miner.py` merge-mines with a parent block it makes up itself, in
the format a Bitcoin pool sends (CPU only, for test networks):

```
contrib/btcq/auxpow-demo-miner.py --rpc http://user:pass@127.0.0.1:17332 --address tbtcq1z... --blocks 1
```

Test: `test/functional/mining_auxpow.py`.
