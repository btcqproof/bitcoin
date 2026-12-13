# BTCQ — Bitcoin Quantum Proof

BTCQ is a new blockchain built on Bitcoin Core (v32.1), with its own genesis block.
Its goal is security against quantum computers from block 0.

Website: https://btcquantumproof.com

> **Status: mainnet launches Sunday 20 December 2026, 16:00 UTC.** The public testnet has been
> live since 5 December 2026. No coin sale, no premine, no dev fee. The genesis block's output is
> `OP_RETURN` and can never be spent.

## Chain parameters (mainnet)

| Parameter | BTCQ | Bitcoin |
|---|---|---|
| Ticker | BTCQ | BTC |
| Max supply | 21,000,000 | 21,000,000 |
| Block time | 10 minutes | 10 minutes |
| Halving | every 210,000 blocks | every 210,000 blocks |
| Initial reward | 50 BTCQ | 50 BTC |
| Proof of work | SHA-256d | SHA-256d |
| P2P port | 7333 | 8333 |
| RPC port | 7332 | 8332 |
| Message start | `b7 c3 e1 d5` | `f9 be b4 d9` |
| Bech32 HRP | `btcq` | `bc` |
| Base58 prefixes | `Q…` (P2PKH), `R…` (P2SH) | `1…`, `3…` |
| Data directory | `~/.btcq` | `~/.bitcoin` |
| Soft forks (BIP34/65/66, CSV, SegWit, Taproot) | active from block 1 | activated over time |

Genesis message (the title of The Block's report of 8 December 2026):
`08/Dec/2026 Anthropic, OpenAI discover 'serious' weakness in elliptic-curve cryptography`

| Genesis field | Value |
|---|---|
| Hash | `0000000082cc99e07b82609fa3a00774a40871904a15932bb9ab34ff66d68a2b` |
| Merkle root | `984491d658f4baf9d14e8142717383cc6eeb486525a3fa1b36d4f52a6909a143` |
| nTime | `1797782401` (2026-12-20 16:00:01 UTC, the launch time) |
| nNonce | `3752311477` |
| nBits | `0x1d00ffff` |

ASERT measures the block schedule from the genesis time. Nodes accept no block after the
genesis block until their clock reaches the genesis time, so mining starts at 16:00 UTC on
20 December 2026 (the usual 2-hour allowance for future timestamps does not let anyone start
early). Block 1 starts at
a difficulty of about 1.4 million (about 10 TH/s); see
[doc/btcq/chain-security.md](doc/btcq/chain-security.md).

The genesis block can be reproduced with `contrib/btcq/mine_genesis.py`.
Run `--selftest` to check that the script reproduces Bitcoin's own genesis block.

## Roadmap

1. **Phase 1: fork setup** *(done)*. New genesis, network identity and branding.
2. **Phase 2: post-quantum signatures** *(done)*.
   - Done: ML-DSA-65 (NIST FIPS 204, security category 3) in `src/crypto/mldsa65`, P2MLDSA outputs (witness v2) in
     consensus, and the rule that every output must be P2MLDSA, P2QSH or OP_RETURN (mainnet and
     the test networks; regtest only with `-test=pqonly`). Wallet: `mldsa()` descriptors, ML-DSA
     addresses only (`btcq1z…`), signing, PSBT, encryption, backups. GUI: BTCQ branding,
     `btcq:` payment links, ML-DSA addresses in the Receive tab. Block weight limit raised
     to 16,000,000 WU for the larger signatures.
     See [doc/btcq/p2mldsa.md](doc/btcq/p2mldsa.md).
   - P2QSH, post-quantum scripts (witness v3, `btcq1r…` addresses): multisig, time locks, HTLCs
     and atomic swaps, where every signature check is ML-DSA-65. Wallet RPCs `getmldsapubkey` and
     `signp2qsh`. Active from the genesis block on mainnet; on the testnet since 7 December 2026.
     See [doc/btcq/p2qsh.md](doc/btcq/p2qsh.md).
   - Chain security: difficulty adjusts at every block (ASERT, 6-hour half-life on mainnet,
     easing every hour without a block), and nodes warn about reorganizations 10 blocks or
     deeper. Merged mining with Bitcoin (AuxPoW, Namecoin
     format) lets Bitcoin pools mine BTCQ at no extra hash cost. See
     [doc/btcq/chain-security.md](doc/btcq/chain-security.md) and
     [doc/btcq/merged-mining.md](doc/btcq/merged-mining.md).
   - Valid ML-DSA signatures are cached, so a transaction is not verified again when its block arrives.
3. **Phase 3: public testnet** *(done, live since 5 December 2026)*: `-testnet4`, explorer, faucet, pool and seed node.
   Mainnet release builds start on mainnet; run them with `-testnet4` for the testnet.
   See [doc/btcq/testnet.md](doc/btcq/testnet.md).
4. **Phase 4: mainnet launch**: Sunday 20 December 2026, 16:00 UTC. Review and audits are welcome at any stage.

## Known open issues

- Testnet3 and signet still use Bitcoin's parameters; the BTCQ public testnet is `-testnet4`.
- Windows and macOS builds are not code-signed or notarized yet.
- Mainnet has one seed node at launch (`seed.btcquantumproof.com`); more are welcome.

## License

MIT, as for Bitcoin Core. See [COPYING](COPYING). This project is based on the work of the Bitcoin Core developers.
