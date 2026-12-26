# P2MLDSA: post-quantum outputs for BTCQ

Status: **implemented in consensus and in the wallet, running on the public testnet. Review and audits are welcome.**

## Summary

BTCQ adds one output type, **P2MLDSA** (witness version 2). It is locked to an
[ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) public key (NIST FIPS 204, security category 3).
On BTCQ mainnet, it and P2QSH (post-quantum scripts, [p2qsh.md](p2qsh.md)) are the only spendable
output types that can be created. Every output, coinbase included, must be P2MLDSA, P2QSH or `OP_RETURN`. So no BTCQ coin is ever
locked to an ECDSA or Schnorr key that a quantum computer could break.

## Output

```
scriptPubKey: OP_2 <32 bytes: SHA256(ML-DSA-65 public key)>
address:      bech32m, witness version 2: btcq1z…  (bcrt1z… on regtest)
```

The output commits to the SHA256 hash of the public key, not to the key itself. The public key
(1,952 bytes) is revealed only when the coin is spent.

## Spending

The witness has exactly two items:

```
<signature> <public key>
```

- **public key**: 1,952 bytes. `SHA256(public key)` must equal the 32-byte program.
- **signature**: 3,309 bytes (`SIGHASH_DEFAULT`), or 3,310 bytes where the last byte is the
  sighash type. As in BIP341, the allowed types are `0x01`–`0x03` and `0x81`–`0x83`, and an
  explicit `0x00` byte is invalid.

There is no script path, no annex and no P2SH wrapping. A P2SH-wrapped witness v2 program is
left unencumbered, as an unknown witness program is in Bitcoin, and is non-standard.

### Signature message

The signature is **ML-DSA-65 with context string** `BTCQ/P2MLDSA/v0` (FIPS 204, pure mode,
hedged signing), over a 32-byte message:

```
message = TaggedHash("BTCQ/MLDSASighash", SigMsg(hash_type, ext_flag = 0))
```

`SigMsg` is the BIP341 signature message, unchanged: it commits to all spent amounts and
scriptPubKeys. Only the tag differs from `TapSighash`. The tag and the ML-DSA context
string both separate these signatures from every other use of the same bytes.

### Errors

| Condition | Script error |
|---|---|
| witness does not have exactly 2 items | `SCRIPT_ERR_MLDSA_WITNESS_SIZE` |
| public key is not 1,952 bytes | `SCRIPT_ERR_MLDSA_PUBKEY_SIZE` |
| `SHA256(public key)` ≠ program | `SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH` |
| signature is not 3,309 or 3,310 bytes | `SCRIPT_ERR_MLDSA_SIG_SIZE` |
| invalid sighash type byte | `SCRIPT_ERR_MLDSA_SIG_HASHTYPE` |
| signature does not verify | `SCRIPT_ERR_MLDSA_SIG` |

## Consensus rules

1. `SCRIPT_VERIFY_MLDSA` is enforced for every block from genesis (`GetBlockScriptFlags`) and
   is part of `MANDATORY_SCRIPT_VERIFY_FLAGS`.
2. `Consensus::Params::pq_only_outputs` (true on BTCQ mainnet, testnet, testnet4 and signet): every output of every
   transaction in a block, coinbase included, must satisfy `CScript::IsPostQuantumOutput()`:
   it must be P2MLDSA or start with `OP_RETURN`. Otherwise the block is invalid
   (`bad-txns-non-pq-output`). The mempool applies the same rule.

Since the genesis output is `OP_RETURN` and rule 2 holds from block 1, every spendable coin
on mainnet is P2MLDSA. ECDSA and Schnorr code stays in the node. It can only ever be
reached on test chains where `pq_only_outputs` is off.

The test networks follow mainnet, so what is tried there is what mainnet runs. Only regtest
keeps `pq_only_outputs = false`, so that the inherited Bitcoin Core test suite keeps working.
On regtest, `-test=pqonly` turns the rule on.

## Sizes and fees

| | Schnorr key path (P2TR) | P2MLDSA |
|---|---|---|
| Output script | 34 bytes | 34 bytes |
| Witness per input | 66 bytes | 5,268 bytes (3,309 signature + 1,952 key + 7 length bytes) |
| Input weight | ~230 WU | ~5,430 WU (~1,360 vbytes) |

A payment with 1 input and 2 outputs weighs 5,818 WU (1,455 vbytes), about 10 times a P2WPKH
payment. With Bitcoin's 4,000,000 WU limit a block would hold only about 690 of them, about
1 transaction per second.

### Dust

An output is dust when spending it would cost more than it is worth at the dust relay fee
(3 sat/vbyte). A P2MLDSA or P2QSH output (witness v2, v3) is spent with at least one ML-DSA-65
signature and public key, an input of 43 + 41 + 5,268 / 4 = 1,401 vbytes, so outputs below
**4,203 satoshis** are not relayed (`GetDustThreshold`). Wallets do not create change below it.

### Block limits

BTCQ raises the block limits 4 times (`src/consensus/consensus.h`):

| | Bitcoin | BTCQ |
|---|---|---|
| `MAX_BLOCK_WEIGHT` | 4,000,000 WU | 16,000,000 WU |
| `MAX_BLOCK_SERIALIZED_SIZE` | 4,000,000 bytes | 16,000,000 bytes |
| `MAX_BLOCK_SIGOPS_COST` | 80,000 | 320,000 |
| `MAX_PROTOCOL_MESSAGE_LENGTH` (P2P) | 4,000,000 bytes | 16,000,000 bytes |
| Minimum `-prune` target | 550 MiB | 6 GiB (regtest: 550 MiB) |

A block holds about 2,750 such payments (about 4.6 per second), close to the number of
transactions in a typical Bitcoin block today. A full block is about 15 MB.

- **No special discount for ML-DSA.** Witness data keeps the normal SegWit discount. A larger
  discount would let the same number of bytes into a block under a different name: raising
  the limit is simpler and easier to reason about.
- **Why now.** Raising the limit after launch needs a hard fork. Lowering it needs only a
  soft fork, and miners can build smaller blocks at any time with `-blockmaxweight`.
- **Standard transactions are unchanged:** `MAX_STANDARD_TX_WEIGHT` stays 400,000 WU (about
  75 ML-DSA inputs) and `MAX_STANDARD_TX_SIGOPS_COST` stays 16,000.
- **Disk.** If every block were full, the chain would grow about 780 GB a year. Pruned nodes
  keep about 6 GB of blocks. Outputs hold only a 32-byte hash of the key, so the UTXO set grows
  no faster than Bitcoin's. Signatures and keys are about 95% of block data, so nodes could
  later drop the witnesses of old blocks (local policy, no consensus change).
- **Verification.** One ML-DSA-65 verification takes about 0.18 ms on one core (measured on
  the build machine), so a full block of about 2,750 takes about 0.5 s, less with parallel
  script checking.

### Why ML-DSA-65

| | ML-DSA-44 | **ML-DSA-65** | ML-DSA-87 |
|---|---|---|---|
| NIST security category | 2 | **3** | 5 |
| Public key / signature | 1,312 / 2,420 B | **1,952 / 3,309 B** | 2,592 / 4,627 B |
| 1-in 2-out payment | 1,073 vB | **1,455 vB** | 1,944 vB |
| Payments per block (4 MWU) | ~930 | **~690** | ~510 |

All three resist every known quantum attack. The category is the margin left if better attacks
on Module-LWE are found later. ML-DSA-65 gives a clearly larger margin than ML-DSA-44 for 36%
more bytes, which suits a chain whose purpose is long-term safety. Other schemes can still be
added later as new witness versions.

## Wallet

### Descriptors

The wallet keeps P2MLDSA keys in a new descriptor, `mldsa()`:

| Form | Meaning |
|---|---|
| `mldsa(WIF/*)`, `mldsa(WIF/n)` | private form: a ranged descriptor, or key number `n` |
| `mldsa(KEYID/*)`, `mldsa(KEYID/n)` | public form: `KEYID` is the hex hash160 of the WIF key's secp256k1 public key |
| `mldsa(PROGRAM)` | one output, given by its 64-hex-character program, its key held elsewhere. `InferDescriptor` gives this form for an output the wallet can solve. |

Key number `i` is the ML-DSA-65 key pair generated (FIPS 204 `KeyGen_internal`) from the seed

```
seed_i = TaggedHash("BTCQ/MLDSAKeyDerive", secret || ser32le(i))
```

where `secret` is the 32 bytes of the WIF key. The secp256k1 public key of that secret never
appears: the public form shows only its hash160. ML-DSA has no public derivation, so new
addresses can only be derived with the secret. The wallet stores the program of every key it
derived (`walletdescriptormldsacache` records), so it lists and recognises its addresses
without the secret, even when it is locked. A watch-only wallet cannot import a ranged public
`mldsa()` descriptor: it would have no way to derive the addresses.

### Encrypted wallets

Bitcoin Core stores each encrypted key under its public key (the key of the database record,
and the IV of the encryption). For the secret of an `mldsa()` descriptor that public key would
be enough for a quantum computer to recover the secret, and with it every ML-DSA key of the
wallet, from a copy of an encrypted wallet file. BTCQ stores that encrypted secret under a
record public key instead:

```
record_key = TaggedHash("BTCQ/MLDSAKeyRecord", secret)    (as a secp256k1 private key)
```

and `DecryptKey` accepts a key whose public key, or whose record public key, matches. The
record public key reveals nothing about the secret. A wallet encrypted by an earlier BTCQ
release is rewritten this way the first time it is unlocked (logged as "removed the public key
of the ML-DSA descriptor secret from the wallet file"); the wallet database overwrites deleted
records (`PRAGMA secure_delete`). Backups made before that still contain the public key: replace
them. An earlier release can still open an upgraded wallet and show its balance, but cannot
unlock it. An unencrypted wallet holds the secret itself, so this does not apply to it.

Test: `test/functional/wallet_mldsa_keyrecord.py`.

### New wallets

Where `pq_only_outputs` holds (every network but regtest), a new wallet gets **only** two
`mldsa()` descriptors, for receiving and change: any other address type could never receive
coins, so the wallet does not offer one, and `createwalletdescriptor` refuses other types.
On regtest a new wallet also gets the four Bitcoin types (`pkh`, `sh(wpkh)`, `wpkh`, `tr`),
which the inherited tests use. The secret of
each is the BIP32 private key at `m/7333h/{0h mainnet, 1h test chains}/0h/{0h receive, 1h change}`
of the wallet seed. Every step is hardened, so it cannot be computed from any xpub the wallet
shows. The output type is `mldsa`: `getnewaddress "" mldsa`, `-addresstype=mldsa`.

Where `pq_only_outputs` holds (every network but regtest, or regtest with `-test=pqonly`):

- `mldsa` is the default address type, and change is always P2MLDSA, whatever `-changetype` says.
- The wallet refuses to pay any address that is not P2MLDSA, with an error, instead of making a
  transaction the network would reject.

Elsewhere, change is P2MLDSA when one of the payments goes to a P2MLDSA address.

### GUI

The Receive tab lists "ML-DSA (post-quantum)" first and selects it, on every network. Where
`pq_only_outputs` holds it is the only choice. Payment links use the `btcq:` scheme.

### Signing

`SignStep` solves P2MLDSA with `BaseSignatureCreator::CreateMLDSASig`, which regenerates the key
pair from the seed (`SigningProvider::GetMLDSASeed`) and signs with fresh randomness (hedged
signing). It works for `sendtoaddress`, `send`, `signrawtransactionwithwallet` and PSBT. In a
PSBT, P2MLDSA inputs default to `SIGHASH_DEFAULT`, as taproot inputs do, giving a 3,309-byte
signature. Fee estimation counts the largest witness items, 5,268 bytes (a 3,310-byte signature with a sighash byte, the key, and two 3-byte lengths), as `MaxSatisfactionWeight`.

## Implementation

- `src/crypto/mldsa65/`: ML-DSA-65 vendored from PQClean (public domain). See its README for
  provenance and the two changes made, which take the key-generation seed and the signing randomness from the caller.
- `src/crypto/mldsa65.{h,cpp}`: C++ wrapper (`KeyGen`, `Sign`, `Verify`).
- `src/script/interpreter.cpp`: `VerifyWitnessProgram` witness v2 branch,
  `CheckMLDSASignature`, and `SignatureHashSchnorr` with `SigVersion::MLDSA`.
- `src/script/solver.cpp`: `TxoutType::WITNESS_V2_MLDSA`.
- `src/validation.cpp`: the `pq_only_outputs` rule in `ContextualCheckBlock` and in mempool `PreChecks`.
- `src/script/descriptor.cpp`: `MLDSADescriptor`, its parser and inference; `DescriptorCache` programs.
- `src/script/sign.cpp`: `CreateMLDSASig`, and P2MLDSA in `SignStep` and `ProduceSignature`.
- `src/wallet/`: the `mldsa` output type, wallet setup (`GenerateMLDSAWalletDescriptor`), change
  and recipient rules, and the program cache records in the wallet database.
- Tests: `src/test/mldsa65_tests.cpp`, which checks known answers against an independent
  implementation (dilithium-py), and `src/test/p2mldsa_tests.cpp`.

## Test status

| Test | Result |
|---|---|
| `test_bitcoin --run_test=mldsa65_tests` | pass (known answers match dilithium-py) |
| `test_bitcoin --run_test=p2mldsa_tests` | pass |
| `test/functional/feature_p2mldsa.py` | pass: mines to P2MLDSA, spends with an ML-DSA signature made by dilithium-py, rejects 8 kinds of bad witness. A real spend with 1 input, 1 P2MLDSA output and 1 OP_RETURN output is 5,706 WU (1,427 vbytes). |
| `test/functional/wallet_p2mldsa.py` | pass: addresses, a wallet spend (5,818 WU, 1,455 vbytes, with the fee exactly as estimated), restart, encryption, PSBT, restore from a descriptor backup, and the `-test=pqonly` rules. |
| `test/functional/wallet_mldsa_keyrecord.py` | pass: no `mldsa()` secret or its public key in an encrypted wallet file (new, `encryptwallet`, imported key); reload, unlock and spend. |
| `script_tests`, `transaction_tests` | pass |

The whole unit test suite (`ctest`) and functional test suite (`test_runner.py`) pass.
Inherited tests whose fixed data assumed Bitcoin mainnet parameters (currency unit,
address and key prefixes, ports, network magic, BIP324 vectors, mainnet chain data) were
regenerated for BTCQ, with the generators in `contrib/testgen/`, or moved to regtest
where mainnet now accepts only P2MLDSA outputs. On a machine that also runs a BTCQ node,
run the functional tests with `TEST_RUNNER_PORT_MIN=20000` to avoid its ports.

## Signature cache

Valid ML-DSA signatures are stored in the signature cache, as ECDSA and Schnorr ones are
(`CachingTransactionSignatureChecker::VerifyMLDSASignature`, entries tagged `M`). A
transaction checked when it enters the mempool is not checked again when its block arrives.
An entry is a salted SHA256 of the signature hash, the public key and the signature: about
5 kB to hash, a few microseconds, against about 175 for a verification.
Test: `p2mldsa_tests/p2mldsa_signature_cache`.

## Not done yet

- Mining software support: `getblocktemplate` users must put the coinbase reward in a P2MLDSA output.
- PSBT fields for partial P2MLDSA data (only complete signatures are stored today), and hardware wallet support.
- Witness pruning: an option to drop the signatures of old, validated blocks.
- An external review of all of the above.
