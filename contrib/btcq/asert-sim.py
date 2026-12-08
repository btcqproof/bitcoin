#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Simulate BTCQ's ASERT difficulty under sudden changes of hash power.

Blocks are found as a Poisson process. The model follows src/pow.cpp: the target comes from
the anchor and the parent's distance from the 10-minute schedule; with late-block easing,
every whole step between the parent's time and the new block's time counts as if the parent
had been that much later. See doc/btcq/chain-security.md.

  asert-sim.py            mainnet settings against the old ones, in the scenarios of the doc
"""
import math
import random

SPACING = 600
TH = 1e12


def difficulty_for(hashrate):
    """Difficulty at which `hashrate` finds a block every 10 minutes."""
    return hashrate * SPACING / 2**32


def run(half_life, anchor_diff, hashrate_at, late_step=0, days=10, seed=1):
    rng = random.Random(seed)
    t, height, blocks = 0.0, 0, []
    while t < days * 86400:
        hashrate = hashrate_at(t)
        base = max(anchor_diff * 2 ** (-((t + SPACING) - SPACING * (height + 1)) / half_life), 1)
        waited, steps = 0.0, 0
        while True:
            diff = max(base * 2 ** (-(steps * late_step) / half_life), 1) if late_step else base
            wait = rng.expovariate(1) * diff * 2**32 / hashrate
            if not late_step or wait < late_step:
                waited += wait
                break
            waited += late_step
            steps += 1
        t += waited
        height += 1
        blocks.append(t)
    return blocks


def report(label, blocks):
    first_day = sum(1 for t in blocks if t < 86400)
    gap = max(b - a for a, b in zip(blocks, blocks[1:]))
    print(f"  {label:44s} first day {first_day:5d} blocks   longest gap {gap / 3600:6.1f} h")


SCENARIOS = {
    "100 TH/s steady from launch": lambda t: 100 * TH,
    "1 EH/s merged miner from launch": lambda t: 1e6 * TH,
    "60 TH/s for 46 min on day 3, otherwise 0.3 TH/s": lambda t: 60 * TH if 3 * 86400 < t < 3 * 86400 + 2760 else 0.3 * TH,
    "100 TH/s, plus 1 EH/s for 6 h on day 3": lambda t: 1e6 * TH if 3 * 86400 < t < 3 * 86400 + 6 * 3600 else 100 * TH,
    "only 5 TH/s (anchor 20x too high)": lambda t: 5 * TH,
}

SETTINGS = [
    ("before: half-life 1 day, anchor at minimum", dict(half_life=86400, anchor_diff=1)),
    ("before, but anchored at 100 TH/s", dict(half_life=86400, anchor_diff=difficulty_for(100 * TH))),
    ("mainnet: 6 h, anchor 100 TH/s, 1 h easing", dict(half_life=6 * 3600, anchor_diff=difficulty_for(100 * TH), late_step=3600)),
]

if __name__ == "__main__":
    for name, hashrate_at in SCENARIOS.items():
        print(name)
        for label, kwargs in SETTINGS:
            report(label, run(hashrate_at=hashrate_at, **kwargs))
