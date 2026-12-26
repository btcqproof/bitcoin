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

- `half_life` (`consensus.asert_half_life`) is **6 hours on mainnet** and 1 day on the test
  networks: for every half-life the chain is behind schedule the target doubles (difficulty
  halves), and for every half-life ahead it halves.
- Integer arithmetic only, with the same cubic approximation of 2^x as Bitcoin Cash (error
  below 0.013%), clamped between 1 and `powLimit`.
- **Anchor** (`consensus.asert_anchor_bits`): on mainnet the anchor target is `0x1a0c0269`,
  difficulty about 1.4 million, which is about 10 TH/s at one block every 10 minutes. The
  genesis block itself stays at the minimum difficulty. Starting from the minimum instead
  would let the first ASIC miners take thousands of blocks in minutes while ASERT catches up.
  The anchor is set low enough that a launch with a few home miners and small rented
  hashrate finds blocks within hours; the 6-hour half-life, not the anchor, is what limits a
  large miner (1 EH/s from launch gets about 740 blocks on the first day at this anchor,
  about 620 at a 100 TH/s anchor).
- **Genesis time = launch time.** ASERT measures the schedule from the genesis timestamp, so
  the mainnet genesis block carries the launch time. A genesis block dated weeks before the
  first mined block would put the chain weeks behind schedule and drop the difficulty to the
  minimum. Nodes also accept no block after the genesis block until their clock reaches the
  genesis time, so mining starts exactly at the launch time; the usual 2-hour allowance for
  future timestamps does not let anyone start early.
- **Late-block easing** (`consensus.asert_late_step`, mainnet only, 1 hour): plain ASERT
  only lowers the difficulty when a block is found. If a large miner leaves suddenly, the
  remaining miners could wait days for the next block. With easing, a block whose own
  timestamp is at least one step after its parent's is targeted as if the parent had been that
  many whole steps later: each hour of waiting makes the next block 2^(1/6), about 12%, easier
  (one half-life, twice as easy, every 6 hours). Whole steps keep the target constant inside
  each hour, so pools and miners that roll the timestamp by seconds are not affected; only a
  job that crosses an hour boundary needs new work, as on Bitcoin's testnet. The easing does
  not carry over: the next block is judged from the late block's own time, by plain ASERT. A
  miner who sets a timestamp up to 2 hours in the future gains at most two steps on that one
  block, and nodes whose clocks are behind will delay such a block.
- Simulated outcomes (`contrib/btcq/asert-sim.py`; 10-minute target, Poisson block finding):

  | Scenario | 1-day half-life, anchor at minimum | 1-day half-life, anchor 10 TH/s | Mainnet now |
  |---|---|---|---|
  | 100 TH/s steady from launch: blocks in the first day | 3,421 | 494 | 258 |
  | 1 EH/s merged miner from launch: blocks in the first day | 5,330 | 2,384 | 736 |
  | 60 TH/s for 46 min, then 0.3 TH/s (the testnet event): longest gap | - | 10 h | 7 h |
  | 100 TH/s, plus 1 EH/s for 6 h on day 3: longest gap | 96 h | 451 h | 18 h |
  | Only 1 TH/s (anchor 10x too high): blocks in the first day | 2,457 | 21 | 47 |

- The result depends only on the previous block (and, for easing, the block's own time), so
  a burst of fast blocks or a miner who leaves cannot stall the chain for weeks, as happens
  with a 2,016-block window.
- On the test networks, a block more than 20 minutes after the previous one may still use
  the minimum difficulty. Because ASERT works from the anchor, those blocks do not lower the
  targets after them.
- Headers sync: `PermittedDifficultyTransition` cannot bound a per-block change without
  block times, so it accepts any change when ASERT is on (as on the test networks). Headers
  sync still checks each header's proof of work and the total work.

ASERT does not by itself stop a 51% attack; it makes the chain recover from one.

Tests: `pow_tests/asert_calculation`, `pow_tests/asert_chain`.

## 2. Reorganization limit: done

`-maxreorgdepth=<n>` is **off by default** (`0` = no limit). An operator who sets it, for
example `-maxreorgdepth=100` (about 17 hours of blocks), makes the node refuse, once it has
finished its initial sync, to switch to a chain that would undo more than `n` blocks of its
active chain. The other branch is marked invalid and logged:

```
Refusing a reorganization of N blocks (more than -maxreorgdepth=100) to <hash>
```

It is off by default because a limit every node applies would let a long network split
leave the network divided for good (see the risk below). Exchanges and other services that
accept large deposits can turn it on for their own nodes.

- This is a local node rule, not a block validity rule: it does not change which blocks are
  valid, only which chain a running node will follow.
- Risk: if the network really splits for longer than `n` blocks, nodes on each side stay on
  their own side and need an operator to rejoin: restart with `-maxreorgdepth=0`, then
  `reconsiderblock <first block of the other branch>`.
- It does not protect a node that is offline or syncing from scratch: during initial sync
  the most-work chain always wins.
- Services that accept BTCQ (exchanges) should wait for more confirmations than usual while
  the hash rate is small, and, if they set a limit, never fewer than that limit for large amounts.

Test: `test/functional/feature_maxreorgdepth.py`.

## 3. Merged mining with Bitcoin (AuxPoW): done

A Bitcoin miner commits the hash of a BTCQ block in its Bitcoin coinbase; the BTCQ block is
valid if the Bitcoin block header that commits to it has enough work for BTCQ's target.
Bitcoin pools can then mine BTCQ at no extra hash cost, and an attacker has to compete with
that share of Bitcoin's hash power. Blocks can still be mined directly.

The format is Namecoin's, so existing merged-mining software works with
`createauxblock` / `submitauxblock`. Details: [merged-mining.md](merged-mining.md).

It only adds security once large Bitcoin pools take part: they have to be approached
before mainnet, with the public testnet as a working demonstration.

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

Merged mining with Bitcoin was chosen, so BTCQ stays SHA-256d. The options that were weighed:

| Option | Security source | Cost |
|---|---|---|
| SHA-256d + merged mining (chosen, implemented) | Share of Bitcoin's hash power, if pools join | Depends on pools joining |
| RandomX only | Independent CPU hash power | Leaves Bitcoin's design; no merged mining |
| Multi-algo: SHA-256d merged + RandomX | Both | Largest change; more complex to review |
| SHA-256d alone | BTCQ's own miners | Simplest; weakest while small |

The public testnet runs with SHA-256d, merged mining, ASERT and the reorganization limit.
