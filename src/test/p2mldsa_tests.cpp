// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <crypto/mldsa65.h>
#include <crypto/sha256.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

const script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_MLDSA};

struct MLDSAKey {
    std::array<uint8_t, mldsa65::PUBKEY_SIZE> pk;
    std::array<uint8_t, mldsa65::SECKEY_SIZE> sk;

    explicit MLDSAKey(FastRandomContext& rng)
    {
        std::array<uint8_t, mldsa65::SEED_SIZE> seed;
        for (auto& b : seed) b = rng.randbits(8);
        mldsa65::KeyGen(seed, pk, sk);
    }

    CScript ScriptPubKey() const
    {
        uint256 program;
        CSHA256().Write(pk.data(), pk.size()).Finalize(program.begin());
        return CScript() << OP_2 << std::vector<unsigned char>(program.begin(), program.end());
    }

    Bytes Sign(const uint256& sighash, FastRandomContext& rng, std::string_view context = MLDSA_SIGNATURE_CONTEXT) const
    {
        std::array<uint8_t, mldsa65::RND_SIZE> rnd;
        for (auto& b : rnd) b = rng.randbits(8);
        std::array<uint8_t, mldsa65::SIGNATURE_SIZE> sig;
        const std::span<const uint8_t> ctx{reinterpret_cast<const uint8_t*>(context.data()), context.size()};
        BOOST_REQUIRE(mldsa65::Sign(sig, sighash, ctx, sk, rnd));
        return {sig.begin(), sig.end()};
    }
};

/** A transaction spending one P2MLDSA output, with its precomputed data. */
struct Spend {
    CTxOut prevout;
    CMutableTransaction tx;
    PrecomputedTransactionData txdata;

    Spend(const CScript& spk, CAmount amount) : prevout{amount, spk}
    {
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(amount - 1000, CScript() << OP_RETURN);
        Refresh();
    }

    void Refresh()
    {
        txdata = PrecomputedTransactionData{};
        // force: the witness is not filled in yet, so Init cannot detect the spend type by itself.
        txdata.Init(tx, {prevout}, /*force=*/true);
    }

    uint256 Sighash(uint8_t hash_type = SIGHASH_DEFAULT, SigVersion sigversion = SigVersion::MLDSA) const
    {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, hash_type, sigversion, txdata, MissingDataBehavior::FAIL));
        return sighash;
    }

    ScriptError Verify(const std::vector<Bytes>& stack, script_verify_flags flags = FLAGS) const
    {
        const CScriptWitness witness{stack};
        ScriptError err;
        const MutableTransactionSignatureChecker checker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::FAIL};
        const bool ok{VerifyScript(CScript(), prevout.scriptPubKey, &witness, flags, checker, &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(p2mldsa_valid_spend)
{
    const MLDSAKey key{m_rng};
    Spend spend{key.ScriptPubKey(), 50 * COIN};
    const Bytes pk{key.pk.begin(), key.pk.end()};

    // Default sighash (no sighash byte).
    BOOST_CHECK_EQUAL(spend.Verify({key.Sign(spend.Sighash(), m_rng), pk}), SCRIPT_ERR_OK);

    // Explicit sighash types, with the sighash byte appended.
    for (const uint8_t hash_type : std::array<uint8_t, 4>{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY}) {
        Bytes sig{key.Sign(spend.Sighash(hash_type), m_rng)};
        sig.push_back(hash_type);
        BOOST_CHECK_EQUAL(spend.Verify({sig, pk}), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mldsa_signature_cache)
{
    const MLDSAKey key{m_rng};
    Spend spend{key.ScriptPubKey(), 50 * COIN};
    const Bytes pk{key.pk.begin(), key.pk.end()};
    const uint256 sighash{spend.Sighash()};
    const Bytes sig{key.Sign(sighash, m_rng)};
    Bytes bad_sig{sig};
    bad_sig[100] ^= 1;

    SignatureCache cache{1 << 20};
    const auto verify{[&](const Bytes& s, bool store) {
        CMutableTransaction mtx{spend.tx};
        mtx.vin[0].scriptWitness = CScriptWitness{std::vector<Bytes>{s, pk}};
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {spend.prevout});
        const CachingTransactionSignatureChecker checker{&tx, 0, spend.prevout.nValue, store, cache, txdata};
        ScriptError err;
        return VerifyScript(CScript(), spend.prevout.scriptPubKey, &tx.vin[0].scriptWitness, FLAGS, checker, &err);
    }};
    const auto entry_for{[&](const Bytes& s) {
        uint256 entry;
        cache.ComputeEntryMLDSA(entry, sighash, s, pk);
        return entry;
    }};

    // A valid signature is stored when asked to, and found again.
    BOOST_CHECK(!cache.Get(entry_for(sig), /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/true));
    BOOST_CHECK(cache.Get(entry_for(sig), /*erase=*/false));
    // An invalid one never is.
    BOOST_CHECK(!verify(bad_sig, /*store=*/true));
    BOOST_CHECK(!cache.Get(entry_for(bad_sig), /*erase=*/false));
    // Block validation (store=false) uses the entry (and marks it for reuse).
    BOOST_CHECK(verify(sig, /*store=*/false));
    // Entries are bound to the key: the same signature with another key does not match.
    uint256 other_key_entry;
    Bytes other_pk{pk};
    other_pk[0] ^= 1;
    cache.ComputeEntryMLDSA(other_key_entry, sighash, sig, other_pk);
    BOOST_CHECK(other_key_entry != entry_for(sig));
}

BOOST_AUTO_TEST_CASE(p2mldsa_invalid_spends)
{
    const MLDSAKey key{m_rng}, other{m_rng};
    Spend spend{key.ScriptPubKey(), 50 * COIN};
    const Bytes pk{key.pk.begin(), key.pk.end()};
    const Bytes sig{key.Sign(spend.Sighash(), m_rng)};

    // Witness shape.
    BOOST_CHECK_EQUAL(spend.Verify({}), SCRIPT_ERR_MLDSA_WITNESS_SIZE);
    BOOST_CHECK_EQUAL(spend.Verify({sig}), SCRIPT_ERR_MLDSA_WITNESS_SIZE);
    BOOST_CHECK_EQUAL(spend.Verify({sig, pk, {}}), SCRIPT_ERR_MLDSA_WITNESS_SIZE);

    // Public key: wrong size, or not the one the output commits to.
    BOOST_CHECK_EQUAL(spend.Verify({sig, Bytes(pk.begin(), pk.end() - 1)}), SCRIPT_ERR_MLDSA_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(spend.Verify({sig, Bytes(other.pk.begin(), other.pk.end())}), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

    // Signature: wrong size, explicit SIGHASH_DEFAULT byte, wrong key, wrong context, sighash type mismatch.
    BOOST_CHECK_EQUAL(spend.Verify({Bytes(sig.begin(), sig.end() - 1), pk}), SCRIPT_ERR_MLDSA_SIG_SIZE);
    Bytes sig_default_byte{sig};
    sig_default_byte.push_back(SIGHASH_DEFAULT);
    BOOST_CHECK_EQUAL(spend.Verify({sig_default_byte, pk}), SCRIPT_ERR_MLDSA_SIG_HASHTYPE);
    Bytes sig_bad_type{sig};
    sig_bad_type.push_back(0x04);
    BOOST_CHECK_EQUAL(spend.Verify({sig_bad_type, pk}), SCRIPT_ERR_MLDSA_SIG_HASHTYPE);
    BOOST_CHECK_EQUAL(spend.Verify({other.Sign(spend.Sighash(), m_rng), pk}), SCRIPT_ERR_MLDSA_SIG);
    BOOST_CHECK_EQUAL(spend.Verify({key.Sign(spend.Sighash(), m_rng, "BTCQ/other"), pk}), SCRIPT_ERR_MLDSA_SIG);
    Bytes sig_all{sig};
    sig_all.push_back(SIGHASH_ALL); // signed for SIGHASH_DEFAULT, claims SIGHASH_ALL: different message
    BOOST_CHECK_EQUAL(spend.Verify({sig_all, pk}), SCRIPT_ERR_MLDSA_SIG);

    // A Taproot-style signature hash is not accepted: the tagged hashes differ.
    BOOST_CHECK(spend.Sighash(SIGHASH_DEFAULT, SigVersion::TAPROOT) != spend.Sighash());
    BOOST_CHECK_EQUAL(spend.Verify({key.Sign(spend.Sighash(SIGHASH_DEFAULT, SigVersion::TAPROOT), m_rng), pk}), SCRIPT_ERR_MLDSA_SIG);

    // Changing the transaction after signing breaks the signature.
    spend.tx.vout[0].nValue -= 1;
    spend.Refresh();
    BOOST_CHECK_EQUAL(spend.Verify({sig, pk}), SCRIPT_ERR_MLDSA_SIG);

    // So does changing the amount of the coin being spent.
    Spend spend2{key.ScriptPubKey(), 50 * COIN};
    const Bytes sig2{key.Sign(spend2.Sighash(), m_rng)};
    spend2.prevout.nValue += 1;
    spend2.Refresh();
    BOOST_CHECK_EQUAL(spend2.Verify({sig2, pk}), SCRIPT_ERR_MLDSA_SIG);
}

BOOST_AUTO_TEST_CASE(p2mldsa_flag_off_is_anyone_can_spend)
{
    // Without SCRIPT_VERIFY_MLDSA a witness v2 program is unencumbered, as in Bitcoin, which makes
    // P2MLDSA a soft fork. BTCQ enforces the flag from its genesis block (GetBlockScriptFlags).
    const MLDSAKey key{m_rng};
    Spend spend{key.ScriptPubKey(), COIN};
    const script_verify_flags no_mldsa{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
    BOOST_CHECK_EQUAL(spend.Verify({{}}, no_mldsa), SCRIPT_ERR_OK);
    // As with Taproot without SCRIPT_VERIFY_TAPROOT, the program is recognised, so the
    // "discourage upgradable witness program" policy flag does not apply to it.
    BOOST_CHECK_EQUAL(spend.Verify({{}}, no_mldsa | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mldsa_output_type)
{
    const MLDSAKey key{m_rng};
    const CScript spk{key.ScriptPubKey()};
    BOOST_CHECK(spk.IsPayToMLDSA());
    BOOST_CHECK(spk.IsPostQuantumOutput());

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::WITNESS_V2_MLDSA);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V2_MLDSA), "witness_v2_mldsa");

    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(spk, dest));
    const auto* unknown{std::get_if<WitnessUnknown>(&dest)};
    BOOST_REQUIRE(unknown);
    BOOST_CHECK_EQUAL(unknown->GetWitnessVersion(), 2U);
    BOOST_CHECK(GetScriptForDestination(dest) == spk);

    // Only P2MLDSA and OP_RETURN outputs are post-quantum outputs.
    BOOST_CHECK((CScript() << OP_RETURN).IsPostQuantumOutput());
    BOOST_CHECK((CScript() << OP_RETURN << std::vector<unsigned char>(40, 0xab)).IsPostQuantumOutput());
    const std::vector<unsigned char> h20(20, 1), h32(32, 1), pk33(33, 2);
    BOOST_CHECK(!(CScript() << OP_1 << h32).IsPostQuantumOutput());                                         // P2TR
    BOOST_CHECK(!(CScript() << OP_0 << h20).IsPostQuantumOutput());                                         // P2WPKH
    BOOST_CHECK(!(CScript() << OP_0 << h32).IsPostQuantumOutput());                                         // P2WSH
    BOOST_CHECK(!(CScript() << OP_HASH160 << h20 << OP_EQUAL).IsPostQuantumOutput());                       // P2SH
    BOOST_CHECK(!(CScript() << OP_DUP << OP_HASH160 << h20 << OP_EQUALVERIFY << OP_CHECKSIG).IsPostQuantumOutput()); // P2PKH
    BOOST_CHECK(!(CScript() << pk33 << OP_CHECKSIG).IsPostQuantumOutput());                                 // P2PK
    BOOST_CHECK(!(CScript() << OP_2 << h20).IsPostQuantumOutput());                                         // v2, wrong size
    BOOST_CHECK(!CScript().IsPostQuantumOutput());
}

BOOST_AUTO_TEST_CASE(mldsa_descriptor_and_signing)
{
    const CKey key{GenerateRandomKey()};
    const std::string wif{EncodeSecret(key)};
    FlatSigningProvider keys;
    std::string error;
    auto descs{Parse("mldsa(" + wif + "/*)", keys, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    const auto& desc{descs[0]};
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->IsSolvable());
    BOOST_CHECK(!desc->CanSelfExpand());
    BOOST_CHECK(desc->GetOutputType() == OutputType::MLDSA);
    BOOST_CHECK(desc->HavePrivateKeys(keys));

    // The public form shows only the key id (hash160), never the public key, and parses back.
    const std::string pub{desc->ToString()};
    BOOST_CHECK(pub.starts_with("mldsa(" + HexStr(key.GetPubKey().GetID()) + "/*)#"));
    BOOST_CHECK(pub.find(HexStr(key.GetPubKey())) == std::string::npos);
    std::string priv;
    BOOST_CHECK(desc->ToPrivateString(keys, priv));
    BOOST_CHECK(priv.starts_with("mldsa(" + wif + "/*)#"));
    FlatSigningProvider none;
    auto pub_descs{Parse(pub, none, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(pub_descs.size() == 1, error);
    BOOST_CHECK(!pub_descs[0]->HavePrivateKeys(none));

    // Deriving addresses needs the secret. What it derives is cached for the public form.
    std::vector<CScript> scripts, from_cache, other;
    FlatSigningProvider out, out_cache;
    DescriptorCache cache;
    BOOST_REQUIRE(desc->Expand(3, keys, scripts, out, &cache));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    BOOST_CHECK(scripts[0].IsPayToMLDSA());
    BOOST_CHECK(!pub_descs[0]->Expand(3, none, from_cache, out_cache));
    BOOST_REQUIRE(pub_descs[0]->ExpandFromCache(3, cache, from_cache, out_cache));
    BOOST_CHECK(from_cache == scripts);
    BOOST_CHECK(!pub_descs[0]->ExpandFromCache(4, cache, other, out_cache));
    BOOST_REQUIRE(desc->Expand(4, keys, other, out));
    BOOST_CHECK(other != scripts);

    // A fixed index gives the same output as that index of the ranged descriptor.
    auto fixed{Parse("mldsa(" + wif + "/3)", keys, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(fixed.size() == 1, error);
    BOOST_CHECK(!fixed[0]->IsRange());
    BOOST_REQUIRE(fixed[0]->Expand(0, keys, other, out));
    BOOST_CHECK(other == scripts);

    // InferDescriptor gives a solvable mldsa(PROGRAM) for a known output, and addr() otherwise.
    const std::string program_hex{HexStr(std::span{scripts[0]}.subspan(2))};
    const auto inferred{InferDescriptor(scripts[0], out_cache)};
    BOOST_CHECK(inferred->IsSolvable());
    BOOST_CHECK(inferred->ToString().starts_with("mldsa(" + program_hex + ")#"));
    BOOST_CHECK_EQUAL(*inferred->MaxSatisfactionWeight(true), 3 + 3310 + 3 + 1952);
    BOOST_CHECK(InferDescriptor(scripts[0], none)->ToString().starts_with("addr("));
    auto reparsed{Parse(inferred->ToString(), none, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(reparsed.size() == 1, error);

    // The signing code spends the output with the seed from ExpandPrivate, and only with it.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(m_rng.rand256()), 0});
    mtx.vout.emplace_back(4000, scripts[0]);
    std::map<COutPoint, Coin> coins;
    coins.emplace(mtx.vin[0].prevout, Coin{CTxOut{5000, scripts[0]}, 1, false});
    std::map<int, bilingual_str> input_errors;
    CMutableTransaction unsigned_tx{mtx};
    BOOST_CHECK(!SignTransaction(unsigned_tx, &out_cache, coins, SignOptions{SIGHASH_DEFAULT}, input_errors));
    FlatSigningProvider signing{out_cache};
    desc->ExpandPrivate(3, keys, signing);
    BOOST_CHECK(SignTransaction(mtx, &signing, coins, SignOptions{SIGHASH_DEFAULT}, input_errors));
    const auto stack{mtx.vin[0].scriptWitness.ToVectors()};
    BOOST_REQUIRE_EQUAL(stack.size(), 2U);
    BOOST_CHECK_EQUAL(stack[0].size(), mldsa65::SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(stack[1].size(), mldsa65::PUBKEY_SIZE);
    CMutableTransaction mtx_all{unsigned_tx};
    BOOST_CHECK(SignTransaction(mtx_all, &signing, coins, SignOptions{SIGHASH_ALL}, input_errors));
    BOOST_CHECK_EQUAL(mtx_all.vin[0].scriptWitness[0].size(), mldsa65::SIGNATURE_SIZE + 1);

    // Outputs nobody can sign for are refused, not mistaken for P2MLDSA (regression test).
    const auto bad_bytes{ParseHex("badbadbadbad")};
    const std::vector<CScript> unsignables{CScript{} << OP_RETURN << std::vector<unsigned char>(4, 0xab),
                                           CScript(bad_bytes.begin(), bad_bytes.end()),
                                           CScript{} << OP_3 << std::vector<unsigned char>(32, 0x01)};
    for (const CScript& unsignable : unsignables) {
        CMutableTransaction other_tx{unsigned_tx};
        std::map<COutPoint, Coin> other_coins;
        other_coins.emplace(other_tx.vin[0].prevout, Coin{CTxOut{5000, unsignable}, 1, false});
        BOOST_CHECK(!SignTransaction(other_tx, &signing, other_coins, SignOptions{SIGHASH_DEFAULT}, input_errors));
    }

    // Malformed descriptors.
    for (const std::string& bad : {"mldsa(" + wif + ")", "mldsa(" + wif + "/2147483648)", "mldsa(" + wif + "/1h)",
                                   std::string{"mldsa(00/*)"}, "wsh(mldsa(" + wif + "/*))", "sh(mldsa(" + wif + "/*))"}) {
        FlatSigningProvider unused;
        BOOST_CHECK_MESSAGE(Parse(bad, unused, error, /*require_checksum=*/false).empty(), bad);
    }
}

BOOST_AUTO_TEST_SUITE_END()
