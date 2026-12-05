# P2MLDSA: post-quantum outputs for BTCQ

Status: **draft, implemented in consensus, not audited.** Wallet support is not done yet.

## Summary

BTCQ adds one output type, **P2MLDSA** (witness version 2). It is locked to an
[ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final) public key (NIST FIPS 204, security category 2).
On BTCQ mainnet it is also the **only** spendable output type that can be created.
Every output, coinbase included, must be P2MLDSA or `OP_RETURN`. So no BTCQ coin is ever
locked to an ECDSA or Schnorr key that a quantum computer could break.

## Output

```
scriptPubKey: OP_2 <32 bytes: SHA256(ML-DSA-44 public key)>
address:      bech32m, witness version 2: btcq1z…  (bcrt1z… on regtest)
```

The output commits to the SHA256 hash of the public key, not to the key itself. The public key
(1,312 bytes) is revealed only when the coin is spent.

## Spending

The witness has exactly two items:

```
<signature> <public key>
```

- **public key**: 1,312 bytes. `SHA256(public key)` must equal the 32-byte program.
- **signature**: 2,420 bytes (`SIGHASH_DEFAULT`), or 2,421 bytes where the last byte is the
  sighash type. As in BIP341, the allowed types are `0x01`–`0x03` and `0x81`–`0x83`, and an
  explicit `0x00` byte is invalid.

There is no script path, no annex and no P2SH wrapping. A P2SH-wrapped witness v2 program is
left unencumbered, as an unknown witness program is in Bitcoin, and is non-standard.

### Signature message

The signature is **ML-DSA-44 with context string** `BTCQ/P2MLDSA/v0` (FIPS 204, pure mode,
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
| public key is not 1,312 bytes | `SCRIPT_ERR_MLDSA_PUBKEY_SIZE` |
| `SHA256(public key)` ≠ program | `SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH` |
| signature is not 2,420 or 2,421 bytes | `SCRIPT_ERR_MLDSA_SIG_SIZE` |
| invalid sighash type byte | `SCRIPT_ERR_MLDSA_SIG_HASHTYPE` |
| signature does not verify | `SCRIPT_ERR_MLDSA_SIG` |

## Consensus rules

1. `SCRIPT_VERIFY_MLDSA` is enforced for every block from genesis (`GetBlockScriptFlags`) and
   is part of `MANDATORY_SCRIPT_VERIFY_FLAGS`.
2. `Consensus::Params::pq_only_outputs` (true on BTCQ mainnet): every output of every
   transaction in a block, coinbase included, must satisfy `CScript::IsPostQuantumOutput()`:
   it must be P2MLDSA or start with `OP_RETURN`. Otherwise the block is invalid
   (`bad-txns-non-pq-output`). The mempool applies the same rule.

Since the genesis output is `OP_RETURN` and rule 2 holds from block 1, every spendable coin
on mainnet is P2MLDSA. ECDSA and Schnorr code stays in the node. It can only ever be
reached on test chains where `pq_only_outputs` is off.

Regtest and the test networks keep `pq_only_outputs = false` for now, so that the
inherited Bitcoin Core test suite keeps working.

## Sizes and fees

| | Schnorr key path (P2TR) | P2MLDSA |
|---|---|---|
| Output script | 34 bytes | 34 bytes |
| Witness per input | 66 bytes | 3,736 bytes (2,420 signature + 1,312 key + 4 length bytes) |
| Input weight | ~230 WU | ~3,900 WU (~975 vbytes) |

With Bitcoin's 4,000,000 WU block limit, a block holds about 1,000 one-input,
one-output P2MLDSA payments instead of several thousand Schnorr ones. Witness data
still gets the SegWit discount. Raising the block weight or changing the discount is
an open question, to be settled before mainnet.

## Implementation

- `src/crypto/mldsa44/`: ML-DSA-44 vendored from PQClean (public domain). See its README for
  provenance and the two changes made, which take the key-generation seed and the signing randomness from the caller.
- `src/crypto/mldsa44.{h,cpp}`: C++ wrapper (`KeyGen`, `Sign`, `Verify`).
- `src/script/interpreter.cpp`: `VerifyWitnessProgram` witness v2 branch,
  `CheckMLDSASignature`, and `SignatureHashSchnorr` with `SigVersion::MLDSA`.
- `src/script/solver.cpp`: `TxoutType::WITNESS_V2_MLDSA`.
- `src/validation.cpp`: the `pq_only_outputs` rule in `ContextualCheckBlock` and in mempool `PreChecks`.
- Tests: `src/test/mldsa44_tests.cpp`, which checks known answers against an independent
  implementation (dilithium-py), and `src/test/p2mldsa_tests.cpp`.

## Test status

| Test | Result |
|---|---|
| `test_bitcoin --run_test=mldsa44_tests` | pass (known answers match dilithium-py) |
| `test_bitcoin --run_test=p2mldsa_tests` | pass |
| `test/functional/feature_p2mldsa.py` | pass: mines to P2MLDSA, spends with an ML-DSA signature made by dilithium-py, rejects 8 kinds of bad witness. A real 1-input, 2-output spend is 4,177 WU (1,045 vbytes). |
| `script_tests`, `transaction_tests` | pass |

These inherited unit tests fail because their fixed data assumes Bitcoin **mainnet**
parameters, which BTCQ changed on purpose: the currency unit, address and key prefixes,
the P2P port, the network magic, a minimum chain work of zero, and `pq_only_outputs`.
They need their test data regenerated, or need to run on regtest:
`amount_tests`, `bip324_tests`, `bloom_tests`, `descriptor_tests`, `key_io_tests`,
`key_tests`, `miner_tests`, `net_peer_connection_tests`, `rpc_tests`,
`script_standard_tests`, `util_tests`, `validation_chainstatemanager_tests`.

## Not done yet

- Wallet: keys, descriptors (`mldsa(...)`), signing in `SignStep` and PSBT, and address generation.
- A signature cache for ML-DSA verification (`CachingTransactionSignatureChecker`).
- Functional tests and a regtest switch for `pq_only_outputs`.
- A `generatetoaddress` / mining path for P2MLDSA coinbase outputs on mainnet.
- Choosing block weight and fee policy for the larger witnesses.
- An external review of all of the above.
