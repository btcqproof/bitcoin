# P2QSH: post-quantum scripts for BTCQ

Status: **implemented in consensus, with functional tests. Not yet active on the public testnet. Review and audits are welcome.**

## Why

A P2MLDSA output ([p2mldsa.md](p2mldsa.md)) can only be spent by one ML-DSA-65 key. That rules
out the contracts Bitcoin users rely on:

- **atomic swaps** (hash time-locked contracts, HTLCs), used by decentralized exchanges such as
  BasicSwap and Komodo Wallet to trade BTCQ for BTC with no custodian,
- **multisig**, for shared custody and exchange cold storage,
- **time locks**, for vaults, inheritance and payment channels.

P2QSH (pay to quantum-safe script hash) adds them while keeping the post-quantum rule: every
signature checked in a P2QSH script is ML-DSA-65. ECDSA and Schnorr checks do not exist in it.

## Output

```
scriptPubKey: OP_3 <32 bytes: SHA256(script)>
address:      bech32m, witness version 3: btcq1r…  (tbtcq1r… on testnet, bcrt1r… on regtest)
```

On chains with the post-quantum output rule (mainnet and the public test networks), P2QSH is
allowed next to P2MLDSA and `OP_RETURN`.

## Spending

```
witness: <stack items...> <script>
```

`SHA256(script)` must equal the program. The script then runs with the remaining items as its
initial stack. The rules follow BIP342 (tapscript) except where noted:

| Rule | P2QSH |
|---|---|
| `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD` | check an **ML-DSA-65** signature; the public key must be 1,952 bytes |
| Empty signature | the check fails (pushes false / adds 0) without failing the script, so k-of-n multisig works |
| Non-empty invalid signature | the script fails |
| `OP_CHECKMULTISIG(VERIFY)` | disabled; use `OP_CHECKSIGADD` |
| Minimal `OP_IF` / `OP_NOTIF` argument | required (consensus) |
| Stack element size | up to 4,000 bytes (pushes and witness items), for ML-DSA keys and signatures |
| Script size | up to 40,000 bytes |
| Initial stack | up to 1,000 items |
| Opcode count limit (201) | none, as in tapscript; the signature budget below bounds the cost |
| `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, `OP_SHA256`, `OP_HASH160`, … | as in Bitcoin |
| Annex, `OP_SUCCESSx` | not defined: there is no annex and no `OP_SUCCESSx` |
| P2SH wrapping | none: a P2SH-wrapped witness v3 program is left unencumbered and is non-standard |

**Signature budget.** As in BIP342, an input starts with a budget of its serialized witness size
plus 50. Every non-empty signature check takes **3,500** from it (BIP342: 50), which is more than
a 3,309-byte signature. A script therefore cannot verify one signature many times: each check has
to be paid for by witness bytes of its own.

**Signature message.** The BIP341 message with `ext_flag` 1, followed by `SHA256(script)` (in place
of the tapleaf hash), `key_version` 0 and the position of the last executed `OP_CODESEPARATOR`
(`0xffffffff` if none), hashed with the `BTCQ/MLDSASighash` tag. The ML-DSA context string is
`BTCQ/P2MLDSA/v0`, as for P2MLDSA. `ext_flag` 1 keeps script signatures apart from P2MLDSA key
spends. Sighash types are those of BIP341.

## Examples

2-of-3 multisig:

```
script:  <pkA> OP_CHECKSIG <pkB> OP_CHECKSIGADD <pkC> OP_CHECKSIGADD OP_2 OP_NUMEQUAL
witness: <sigC> <> <sigA> <script>      (signed by A and C; B left empty)
```

About 3,350 vbytes for the spend: three 1,952-byte keys in the script and two signatures.

HTLC (atomic swap):

```
script:  OP_IF
           OP_SHA256 <H> OP_EQUALVERIFY <pkB> OP_CHECKSIG
         OP_ELSE
           <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <pkA> OP_CHECKSIG
         OP_ENDIF
claim:   <sigB> <preimage> <1> <script>
refund:  <sigA> <> <script>             (nLockTime >= locktime)
```

Keys can also be passed in the witness and checked by hash (`OP_DUP OP_SHA256 <SHA256(pk)>
OP_EQUALVERIFY OP_CHECKSIG`), which keeps the script small.

## Activation

P2QSH is enforced with the same flag as P2MLDSA (`SCRIPT_VERIFY_MLDSA`), from the genesis block,
and is part of mainnet from launch.

On the public testnet, no witness v3 output could be created before (only P2MLDSA and `OP_RETURN`
outputs were valid), so nodes with and without P2QSH agree on the existing chain. Older testnet
nodes reject blocks with P2QSH outputs, though, so the first such block splits them off: testnet
node operators need to upgrade before P2QSH is used there.

## Wallet

The wallet does not create or sign P2QSH scripts yet. Transactions are built with raw transaction
tools (see `test/functional/feature_p2qsh.py`). Descriptor and PSBT support are next.

## Code

- `src/script/interpreter.cpp`: `VerifyWitnessProgram` (witness v3), `EvalChecksigQScript`,
  `SigVersion::QSCRIPT` in `EvalScript`, `ExecuteWitnessScript` and `SignatureHashSchnorr`.
- `src/script/script.h`: `IsPayToQScriptHash`, `IsPostQuantumOutput`.
- `src/script/solver.cpp`: `TxoutType::WITNESS_V3_QSCRIPTHASH` (`witness_v3_qscripthash`).
- Test: `test/functional/feature_p2qsh.py`.
