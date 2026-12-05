# Chain security: difficulty, reorganizations, mining

A new SHA-256 chain is small next to Bitcoin: a miner who rents a tiny part of Bitcoin's
hash power can outpace it. This page describes what BTCQ does about it, and what is still
open.

## 1. Difficulty adjusts at every block (ASERT): done

BTCQ uses **aserti3-2d**, the algorithm Bitcoin Cash has used since November 2020, instead
of Bitcoin's retarget every 2,016 blocks (`src/pow.cpp`, `CalculateASERT`).

The target of each block is computed from a fixed anchor (the genesis block) and how far
the chain is ahead of or behind its ideal schedule of one block every 10 minutes:

```
target = anchor_target * 2^((time_since_anchor_parent - 600 * (blocks_since_anchor + 1)) / half_life)
```

- `half_life` is **1 day** (`consensus.asert_half_life`): for every day the chain is behind
  schedule the target doubles (difficulty halves), and for every day ahead it halves.
- Integer arithmetic only, with the same cubic approximation of 2^x as Bitcoin Cash (error
  below 0.013%), clamped between 1 and `powLimit`.
- The result depends only on the previous block, so a burst of fast blocks or a miner who
  leaves cannot stall the chain for weeks, as happens with a 2,016-block window.
- On the test network, a block more than 20 minutes after the previous one may still use the
  minimum difficulty. Because ASERT works from the anchor, those blocks do not lower the
  targets after them.
- `consensus.asert_anchor_bits` can set the anchor target separately from the genesis
  block. For mainnet it should be set at launch from the expected hash power, so that the
  first blocks are not mined at the minimum difficulty in a few minutes.
- Headers sync: `PermittedDifficultyTransition` cannot bound a per-block change without
  block times, so it accepts any change when ASERT is on (as on the test networks). Headers
  sync still checks each header's proof of work and the total work.

ASERT does not by itself stop a 51% attack; it makes the chain recover from one.

Tests: `pow_tests/asert_calculation`, `pow_tests/asert_chain`.

## 2. Reorganization limit: done

`-maxreorgdepth=<n>` (default **100** blocks, about 17 hours; **0** on regtest). Once a node
has finished its initial sync, it refuses to switch to a chain that would undo more than
`n` blocks of its active chain. The other branch is marked invalid and logged:

```
Refusing a reorganization of N blocks (more than -maxreorgdepth=100) to <hash>
```

- This is a local node rule, not a block validity rule: it does not change which blocks are
  valid, only which chain a running node will follow.
- Risk: if the network really splits for longer than `n` blocks, nodes on each side stay on
  their own side and need an operator to rejoin: restart with `-maxreorgdepth=0`, then
  `reconsiderblock <first block of the other branch>`.
- It does not protect a node that is offline or syncing from scratch: during initial sync
  the most-work chain always wins.
- Services that accept BTCQ (exchanges) should wait for more confirmations than usual while
  the hash rate is small, and never fewer than this limit for large amounts.

Test: `test/functional/feature_maxreorgdepth.py`.

## 3. Merged mining with Bitcoin: not done, design decision needed

With merged mining (AuxPoW, as Namecoin, RSK and others use), a Bitcoin miner commits the
hash of a BTCQ block in its Bitcoin coinbase; a BTCQ block is valid if the Bitcoin block
header that commits to it has enough work for BTCQ's target. Bitcoin pools can then mine
BTCQ at no extra cost, and an attacker has to compete with that share of Bitcoin's hash
power.

What it needs:

- An extended block header: the BTCQ header plus the parent Bitcoin coinbase, its Merkle
  branch and the parent header. This changes block and header serialization, headers sync,
  storage, mining RPCs (`createauxblock` / `submitauxblock`) and almost every test that
  builds blocks.
- Pools that actually run it. It only adds security if large Bitcoin pools take part.

It is a hard fork of the block format: it must be decided before mainnet.

## 4. A different mining algorithm (for example RandomX): not done, conflicts with 3

A CPU algorithm such as RandomX takes BTCQ out of reach of Bitcoin's ASICs, so nobody can
rent Bitcoin hash power against it. But:

- **It cannot be combined with merged mining with Bitcoin**: Bitcoin miners can only
  merge-mine a chain that uses SHA-256d.
- CPU and GPU hash power can also be rented, and botnets mine CPU coins.
- It moves away from "Bitcoin's design", one of the project's main promises.

If both goals matter, the known compromise is **multi-algorithm mining** (as Myriad and
DigiByte do): blocks can be mined with SHA-256d (merged-mined with Bitcoin) or with RandomX,
each algorithm with its own difficulty and a share of the blocks. It is the largest of
these changes.

Options to choose from before mainnet:

| Option | Security source | Cost |
|---|---|---|
| SHA-256d + merged mining | Share of Bitcoin's hash power, if pools join | Large code change; depends on pools |
| RandomX only | Independent CPU hash power | Leaves Bitcoin's design; no merged mining |
| Multi-algo: SHA-256d merged + RandomX | Both | Largest change; more complex to review |
| SHA-256d alone (current) | BTCQ's own miners | Simplest; weakest while small |

The public testnet runs with SHA-256d, ASERT and the reorganization limit, so these can be
tested now; the testnet can be restarted with a new algorithm later.
