# BTCQ — Bitcoin Quantum Proof

BTCQ is a new blockchain built on Bitcoin Core (v32.1), with its own genesis block.
Its goal is security against quantum computers from block 0.

Website: https://btcquantumproof.com

> **Status: public testnet (Phase 3 done).** There is no mainnet yet, no coin sale and no premine.
> The genesis block's output is `OP_RETURN` and can never be spent.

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

Genesis message: `Crypto Times 05/Dec/2026 BTC Plunges 17% to $43K as Quantum Panic, $3.79B Liquidations Hit`

| Genesis field | Value |
|---|---|
| Hash | `00000000399194fc6cbdf60ecb909cb7c20f4757380a876db33974910cd6fb82` |
| Merkle root | `05e9c14c5f07a6c0dc33e91c9ed57d25352c1292f3a18f64e94d7cb7aeeb1798` |
| nTime | `1796428800` (2026-12-05 00:00:00 UTC) |
| nNonce | `327452573` |
| nBits | `0x1d00ffff` |

The genesis block can be reproduced with `contrib/btcq/mine_genesis.py`.
Run `--selftest` to check that the script reproduces Bitcoin's own genesis block.

## Roadmap

1. **Phase 1: fork setup** *(done)*. New genesis, network identity and branding.
2. **Phase 2: post-quantum signatures** *(done)*.
   - Done: ML-DSA-65 (NIST FIPS 204, security category 3) in `src/crypto/mldsa65`, P2MLDSA outputs (witness v2) in
     consensus, and the rule that every output must be P2MLDSA or OP_RETURN (mainnet and the
     test networks; regtest only with `-test=pqonly`). Wallet: `mldsa()` descriptors, ML-DSA
     addresses only (`btcq1z…`), signing, PSBT, encryption, backups. GUI: BTCQ branding,
     `btcq:` payment links, ML-DSA addresses in the Receive tab. Block weight limit raised
     to 16,000,000 WU for the larger signatures.
     See [doc/btcq/p2mldsa.md](doc/btcq/p2mldsa.md).
   - Chain security: difficulty adjusts at every block (ASERT) and nodes refuse reorganizations
     deeper than 100 blocks once synced. Merged mining with Bitcoin (AuxPoW, Namecoin
     format) lets Bitcoin pools mine BTCQ at no extra hash cost. See
     [doc/btcq/chain-security.md](doc/btcq/chain-security.md) and
     [doc/btcq/merged-mining.md](doc/btcq/merged-mining.md).
   - Valid ML-DSA signatures are cached, so a transaction is not verified again when its block arrives.
3. **Phase 3: public testnet** *(done, live since 5 December 2026)*: `-testnet4`, explorer, faucet, pool and seed node.
   The desktop app and the node have a built-in CPU miner (Mining box, `setgenerate`); testnet
   release builds start on the testnet by default (`-DBTCQ_DEFAULT_CHAIN=testnet4`).
   See [doc/btcq/testnet.md](doc/btcq/testnet.md).
4. **Phase 4: mainnet launch**, announced in advance. Review and audits are welcome at any stage.

## Known open issues

- Testnet3 and signet still use Bitcoin's parameters; the BTCQ public testnet is `-testnet4`.
- Windows and macOS builds are not code-signed or notarized yet.
- Mainnet launch parameters (the launch-day genesis headline, more seed nodes) are still to be set.

## License

MIT, as for Bitcoin Core. See [COPYING](COPYING). This project is based on the work of the Bitcoin Core developers.
