# P2QSH: post-quantum scripts for BTCQ

Status: **implemented in consensus, with functional tests. Active on the public testnet since 7 December 2026 and on mainnet from the genesis block. Review and audits are welcome.**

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
| Opcode count limit (201) | none, as in tapscript; the budget below bounds the cost of signature checks and of hashing or copying large elements |
| `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, `OP_SHA256`, `OP_HASH160`, … | as in Bitcoin |
| Annex, `OP_SUCCESSx` | not defined: there is no annex and no `OP_SUCCESSx` |
| P2SH wrapping | none: a P2SH-wrapped witness v3 program is left unencumbered and is non-standard |

**Signature budget.** As in BIP342, an input starts with a budget of its serialized witness size
plus 50. Every non-empty signature check takes **3,500** from it (BIP342: 50), which is more than
a 3,309-byte signature. A script therefore cannot verify one signature many times: each check has
to be paid for by witness bytes of its own.

Elements may be up to 4,000 bytes, against 520 in tapscript. So that hashing or copying them cannot
cost much more than tapscript allows, every executed opcode that hashes (`OP_SHA256`, `OP_HASH160`,
`OP_HASH256`, `OP_RIPEMD160`, `OP_SHA1`) or copies (`OP_DUP`, `OP_2DUP`, `OP_3DUP`, `OP_OVER`,
`OP_2OVER`, `OP_2ROT`, `OP_PICK`, `OP_ROLL`, `OP_TUCK`, `OP_IFDUP`, `OP_TOALTSTACK`,
`OP_FROMALTSTACK`) an element longer than 520 bytes also takes `(size - 520) / 2` from the budget
(integer division), for each such element it reads. Elements of up to 520 bytes cost nothing extra,
as in tapscript. A key checked by hash (`OP_DUP OP_SHA256 <h> OP_EQUALVERIFY OP_CHECKSIG`) takes
2 × 716 for the copy and the hash, which its 1,952 witness bytes more than pay for.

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
nodes need build 5559391 or later (P2QSH has been in use there since 7 December 2026, 18:00 UTC).

## Wallet

The wallet signs P2QSH inputs with the keys of its own P2MLDSA addresses:

- `getmldsapubkey <address>`: the 1,952-byte ML-DSA-65 key of a wallet address, to put in a script.
- `decodescript <script>`: the `p2qsh` field gives the script's P2QSH address and output script.
- `signp2qsh <tx> <input> <script> <address> [prevtxs] [witness] [sighashtype]`: signs the input
  with the address's key. With `witness` (stack items before the script, bottom first; `"sig"` is
  the new signature, `""` an empty item), it also sets the input's witness and checks it.

HTLC claim, then refund after the lock time:

```
bitcoin-cli signp2qsh "$TX" 0 "$SCRIPT" "$ADDR_B" null '["sig", "<preimage hex>", "01"]'
bitcoin-cli signp2qsh "$REFUND_TX" 0 "$SCRIPT" "$ADDR_A" null '["sig", ""]'
```

2-of-3 multisig: each signer runs `signp2qsh` without `witness` and passes on the `signature`; the
last one adds the others' signatures to the witness (`["", "sig", "<sigA>"]`). See
`test/functional/wallet_p2qsh.py`.

The wallet does not yet track P2QSH outputs as its own (they are not in descriptors), and PSBT
support is still to come.

## Code

- `src/script/interpreter.cpp`: `VerifyWitnessProgram` (witness v3), `EvalChecksigQScript`,
  `SigVersion::QSCRIPT` in `EvalScript`, `ExecuteWitnessScript` and `SignatureHashSchnorr`.
- `src/script/script.h`: `IsPayToQScriptHash`, `IsPostQuantumOutput`.
- `src/script/solver.cpp`: `TxoutType::WITNESS_V3_QSCRIPTHASH` (`witness_v3_qscripthash`).
- Wallet: `getmldsapubkey`, `signp2qsh` (`src/wallet/rpc/spend.cpp`), `SignP2QSHInput` (`src/script/sign.cpp`).
- Tests: `test/functional/feature_p2qsh.py`, `test/functional/wallet_p2qsh.py`.
