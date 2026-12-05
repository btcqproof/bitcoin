// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <consensus/amount.h>
#include <crypto/mldsa44.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/solver.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

const script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_MLDSA};

struct MLDSAKey {
    std::array<uint8_t, mldsa44::PUBKEY_SIZE> pk;
    std::array<uint8_t, mldsa44::SECKEY_SIZE> sk;

    explicit MLDSAKey(FastRandomContext& rng)
    {
        std::array<uint8_t, mldsa44::SEED_SIZE> seed;
        for (auto& b : seed) b = rng.randbits(8);
        mldsa44::KeyGen(seed, pk, sk);
    }

    CScript ScriptPubKey() const
    {
        uint256 program;
        CSHA256().Write(pk.data(), pk.size()).Finalize(program.begin());
        return CScript() << OP_2 << std::vector<unsigned char>(program.begin(), program.end());
    }

    Bytes Sign(const uint256& sighash, FastRandomContext& rng, std::string_view context = MLDSA_SIGNATURE_CONTEXT) const
    {
        std::array<uint8_t, mldsa44::RND_SIZE> rnd;
        for (auto& b : rnd) b = rng.randbits(8);
        std::array<uint8_t, mldsa44::SIGNATURE_SIZE> sig;
        const std::span<const uint8_t> ctx{reinterpret_cast<const uint8_t*>(context.data()), context.size()};
        BOOST_REQUIRE(mldsa44::Sign(sig, sighash, ctx, sk, rnd));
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
        CScriptWitness witness;
        witness.stack = stack;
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

BOOST_AUTO_TEST_SUITE_END()
