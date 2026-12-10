# BTCQ public testnet

The BTCQ test network uses the `testnet4` chain name. Its coins have no value and the
network may be restarted.

| | |
|---|---|
| Start a node | `bitcoind -testnet4` (GUI: `bitcoin-qt -testnet4`) |
| P2P port | 17333 |
| RPC port | 17332 |
| Addresses | `tbtcq1z…` (P2MLDSA, bech32m) |
| Seed | `seed.btcquantumproof.com` (DNS), node on port 17333 |
| Explorer | https://explorer.btcquantumproof.com |
| Faucet | https://faucet.btcquantumproof.com |
| Merged mining | `createauxblock` / `submitauxblock`, chain ID `0x7333` ([merged-mining.md](merged-mining.md)) |
| Pool (solo payouts) | `stratum+tcp://pool.btcquantumproof.com:3333`, user = your `tbtcq1z…` address |
| Downloads | https://testnet.btcquantumproof.com |

Rules are the same as mainnet: only P2MLDSA and OP_RETURN outputs, 16M block weight,
ASERT difficulty at every block (half-life one day), `-maxreorgdepth` 100, blocks mined
directly or merge-mined with a SHA-256d parent chain (AuxPoW). Differences:
a lower minimum difficulty (as signet, `powLimit` 00000377ae…) so CPUs can mine, and a
minimum-difficulty block is allowed when a block comes more than 20 minutes after the
previous one.

Genesis: `0000026cbddde0b81ce27ae4d199f3f4caab9ddb1d05533f360f35556335ae10`, message
"BTCQ testnet 05/Dec/2026 post-quantum signatures from block 0", output OP_RETURN.

## Quick start

```
bitcoind -testnet4 -daemon
bitcoin-cli -testnet4 createwallet main
bitcoin-cli -testnet4 getnewaddress
```

Ask the faucet for coins, or mine: point a SHA-256d miner at the pool with your address
as the user name. In solo mode, whoever finds a block gets its whole reward, paid by the
block itself to that address.

Testnet release builds start on the testnet by default (they are built with
`-DBTCQ_DEFAULT_CHAIN=testnet4`), so `-testnet4` can be left out with them; `-chain=main`
selects mainnet. Builds from source start on mainnet unless built with that option.

## Mining

Mine with any SHA-256d miner (a Bitaxe, an ASIC, or a CPU miner such as cpuminer) pointed at
the pool, or at your own node through `getblocktemplate`. The desktop app and the node have no
built-in miner: it was removed because antivirus programs flag any program that contains one.
Mined coins can be spent after 100 blocks.

## Verifying downloads

`SHA256SUMS` is signed with the BTCQ release key (`contrib/btcq/release-key.asc`,
fingerprint `3AA4 F08F FBCA FF6B 2935 E60B 6DDA A196 128A E3E7`):

```
gpg --import contrib/btcq/release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

Windows and macOS builds are not signed with an Authenticode or Apple Developer certificate
yet: Windows may show a SmartScreen warning. On macOS 15 and newer the first start shows
"Apple could not verify...": click Done, then System Settings > Privacy & Security > Open Anyway
(or run `xattr -dr com.apple.quarantine /Applications/BTCQ-Qt.app`). macOS builds are made by `.github/workflows/release-macos.yml`.
