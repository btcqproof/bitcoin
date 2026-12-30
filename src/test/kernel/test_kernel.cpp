// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/bitcoinkernel.h>
#include <kernel/bitcoinkernel_wrapper.h>
#include <util/byte_units.h>
#include <util/fs.h>

// Boost.Test's SIGSTKSZ alternate stack can be smaller than Linux requires on musl.
#define BOOST_TEST_DISABLE_ALT_STACK
#define BOOST_TEST_MODULE Bitcoin Kernel Test Suite
#include <boost/test/included/unit_test.hpp>

#include <test/kernel/block_data.h>
#include <test/util/common.h>

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <random>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace btck;

std::string random_string(uint32_t length)
{
    const std::string chars = "0123456789"
                              "abcdefghijklmnopqrstuvwxyz"
                              "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    static std::random_device rd;
    static std::default_random_engine dre{rd()};
    static std::uniform_int_distribution<> distribution(0, chars.size() - 1);

    std::string random;
    random.reserve(length);
    for (uint32_t i = 0; i < length; i++) {
        random += chars[distribution(dre)];
    }
    return random;
}

std::vector<std::byte> hex_string_to_byte_vec(std::string_view hex)
{
    std::vector<std::byte> bytes;
    bytes.reserve(hex.length() / 2);

    for (size_t i{0}; i < hex.length(); i += 2) {
        uint8_t byte_value;
        auto [ptr, ec] = std::from_chars(hex.data() + i, hex.data() + i + 2, byte_value, 16);

        if (ec != std::errc{} || ptr != hex.data() + i + 2) {
            throw std::invalid_argument("Invalid hex character");
        }
        bytes.push_back(static_cast<std::byte>(byte_value));
    }
    return bytes;
}

std::string byte_span_to_hex_string_reversed(std::span<const std::byte> bytes)
{
    std::ostringstream oss;

    // Iterate in reverse order
    for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) {
        oss << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<unsigned int>(static_cast<uint8_t>(*it));
    }

    return oss.str();
}

constexpr auto VERIFY_ALL_PRE_SEGWIT{ScriptVerificationFlags::P2SH | ScriptVerificationFlags::DERSIG |
                                     ScriptVerificationFlags::NULLDUMMY | ScriptVerificationFlags::CHECKLOCKTIMEVERIFY |
                                     ScriptVerificationFlags::CHECKSEQUENCEVERIFY};
constexpr auto VERIFY_ALL_PRE_TAPROOT{VERIFY_ALL_PRE_SEGWIT | ScriptVerificationFlags::WITNESS};

void check_equal(std::span<const std::byte> _actual, std::span<const std::byte> _expected, bool equal = true)
{
    std::span<const uint8_t> actual{reinterpret_cast<const unsigned char*>(_actual.data()), _actual.size()};
    std::span<const uint8_t> expected{reinterpret_cast<const unsigned char*>(_expected.data()), _expected.size()};
    BOOST_CHECK_EQUAL_COLLECTIONS(
        actual.begin(), actual.end(),
        expected.begin(), expected.end());
}

class TestLog
{
public:
    void LogMessage(std::string_view message)
    {
        std::cout << "kernel: " << message;
    }
};

struct TestDirectory {
    fs::path m_directory;
    TestDirectory(std::string directory_name)
        : m_directory{fs::path{fs::temp_directory_path()} / fs::u8path(directory_name + "_🌽_" + random_string(16))}
    {
        fs::create_directories(m_directory);
    }

    ~TestDirectory()
    {
        fs::remove_all(m_directory);
    }
};

class TestKernelNotifications : public KernelNotifications
{
public:
    void HeaderTipHandler(SynchronizationState state, int64_t height, int64_t timestamp, bool presync) override
    {
        BOOST_CHECK_GT(timestamp, 0);
    }

    void FlushErrorHandler(std::string_view error) override
    {
        std::cout << error << std::endl;
    }

    void FatalErrorHandler(std::string_view error) override
    {
        std::cout << error << std::endl;
    }
};

class TestValidationInterface : public ValidationInterface
{
public:
    std::optional<std::vector<std::byte>> m_expected_valid_block = std::nullopt;

    void BlockChecked(Block block, BlockValidationStateView state) override
    {
        if (m_expected_valid_block.has_value()) {
            auto ser_block{block.ToBytes()};
            check_equal(m_expected_valid_block.value(), ser_block);
        }

        auto mode{state.GetValidationMode()};
        switch (mode) {
        case ValidationMode::VALID: {
            std::cout << "Valid block" << std::endl;
            return;
        }
        case ValidationMode::INVALID: {
            std::cout << "Invalid block: ";
            auto result{state.GetBlockValidationResult()};
            switch (result) {
            case BlockValidationResult::UNSET:
                std::cout << "initial value. Block has not yet been rejected" << std::endl;
                break;
            case BlockValidationResult::HEADER_LOW_WORK:
                std::cout << "the block header may be on a too-little-work chain" << std::endl;
                break;
            case BlockValidationResult::CONSENSUS:
                std::cout << "invalid by consensus rules (excluding any below reasons)" << std::endl;
                break;
            case BlockValidationResult::CACHED_INVALID:
                std::cout << "this block was cached as being invalid and we didn't store the reason why" << std::endl;
                break;
            case BlockValidationResult::INVALID_HEADER:
                std::cout << "invalid proof of work or time too old" << std::endl;
                break;
            case BlockValidationResult::MUTATED:
                std::cout << "the block's data didn't match the data committed to by the PoW" << std::endl;
                break;
            case BlockValidationResult::MISSING_PREV:
                std::cout << "We don't have the previous block the checked one is built on" << std::endl;
                break;
            case BlockValidationResult::INVALID_PREV:
                std::cout << "A block this one builds on is invalid" << std::endl;
                break;
            case BlockValidationResult::TIME_FUTURE:
                std::cout << "block timestamp was > 2 hours in the future (or our clock is bad)" << std::endl;
                break;
            }
            return;
        }
        case ValidationMode::INTERNAL_ERROR: {
            std::cout << "Internal error" << std::endl;
            return;
        }
        }
    }

    void BlockConnected(Block block, BlockTreeEntry entry) override
    {
        std::cout << "Block connected." << std::endl;
    }

    void PowValidBlock(BlockTreeEntry entry, Block block) override
    {
        std::cout << "Block passed pow verification" << std::endl;
    }

    void BlockDisconnected(Block block, BlockTreeEntry entry) override
    {
        std::cout << "Block disconnected." << std::endl;
    }
};

void run_verify_test(
    const ScriptPubkey& spent_script_pubkey,
    const Transaction& spending_tx,
    const PrecomputedTransactionData* precomputed_txdata,
    int64_t amount,
    unsigned int input_index,
    bool taproot)
{
    auto status = ScriptVerifyStatus::OK;

    if (taproot) {
        BOOST_CHECK(spent_script_pubkey.Verify(
            amount,
            spending_tx,
            precomputed_txdata,
            input_index,
            ScriptVerificationFlags::ALL,
            status));
        BOOST_CHECK(status == ScriptVerifyStatus::OK);
    } else {
        BOOST_CHECK(!spent_script_pubkey.Verify(
            amount,
            spending_tx,
            precomputed_txdata,
            input_index,
            ScriptVerificationFlags::ALL,
            status));
        BOOST_CHECK(status == ScriptVerifyStatus::ERROR_SPENT_OUTPUTS_REQUIRED);
    }

    BOOST_CHECK(spent_script_pubkey.Verify(
        amount,
        spending_tx,
        precomputed_txdata,
        input_index,
        VERIFY_ALL_PRE_TAPROOT,
        status));
    BOOST_CHECK(status == ScriptVerifyStatus::OK);

    BOOST_CHECK(spent_script_pubkey.Verify(
        0,
        spending_tx,
        precomputed_txdata,
        input_index,
        VERIFY_ALL_PRE_SEGWIT,
        status));
    BOOST_CHECK(status == ScriptVerifyStatus::OK);
}

template <typename T>
concept HasToBytes = requires(T t) {
    { t.ToBytes() } -> std::convertible_to<std::span<const std::byte>>;
};

template <typename T>
void CheckHandle(T object, T distinct_object)
{
    BOOST_CHECK(object.get() != nullptr);
    BOOST_CHECK(distinct_object.get() != nullptr);
    BOOST_CHECK(object.get() != distinct_object.get());

    if constexpr (HasToBytes<T>) {
        const auto object_bytes = object.ToBytes();
        const auto distinct_bytes = distinct_object.ToBytes();
        BOOST_CHECK(!std::ranges::equal(object_bytes, distinct_bytes));
    }

    // Copy constructor
    T object2(distinct_object);
    BOOST_CHECK_NE(distinct_object.get(), object2.get());
    if constexpr (HasToBytes<T>) {
        check_equal(distinct_object.ToBytes(), object2.ToBytes());
    }

    // Copy assignment
    T object3{distinct_object};
    object2 = object3;
    BOOST_CHECK_NE(object3.get(), object2.get());
    if constexpr (HasToBytes<T>) {
        check_equal(object3.ToBytes(), object2.ToBytes());
    }

    // Move constructor
    auto* original_ptr = object2.get();
    T object4{std::move(object2)};
    BOOST_CHECK_EQUAL(object4.get(), original_ptr);
    BOOST_CHECK_EQUAL(object2.get(), nullptr); // NOLINT(bugprone-use-after-move)
    if constexpr (HasToBytes<T>) {
        check_equal(object4.ToBytes(), object3.ToBytes());
    }

    // Move assignment
    original_ptr = object4.get();
    object2 = std::move(object4);
    BOOST_CHECK_EQUAL(object2.get(), original_ptr);
    BOOST_CHECK_EQUAL(object4.get(), nullptr); // NOLINT(bugprone-use-after-move)
    if constexpr (HasToBytes<T>) {
        check_equal(object2.ToBytes(), object3.ToBytes());
    }

    // Self move-assignment must not destroy the held resource.
    // Use a reference to avoid -Wself-move warnings.
    original_ptr = object2.get();
    auto& object2_ref = object2;
    object2 = std::move(object2_ref);
    BOOST_CHECK_EQUAL(object2.get(), original_ptr);
    if constexpr (HasToBytes<T>) {
        check_equal(object2.ToBytes(), object3.ToBytes());
    }
}

template <typename RangeType>
    requires std::ranges::random_access_range<RangeType>
void CheckRange(const RangeType& range, size_t expected_size)
{
    using value_type = std::ranges::range_value_t<RangeType>;

    BOOST_CHECK_EQUAL(range.size(), expected_size);
    BOOST_REQUIRE(range.size() > 0); // Some checks below assume a non-empty range
    BOOST_REQUIRE(!range.empty());

    BOOST_CHECK(range.begin() != range.end());
    BOOST_CHECK_EQUAL(std::distance(range.begin(), range.end()), static_cast<std::ptrdiff_t>(expected_size));
    BOOST_CHECK(range.cbegin() == range.begin());
    BOOST_CHECK(range.cend() == range.end());

    for (size_t i = 0; i < range.size(); ++i) {
        BOOST_CHECK_EQUAL(range[i].get(), (*(range.begin() + i)).get());
    }

    BOOST_CHECK_THROW(range.at(expected_size), std::out_of_range);

    BOOST_CHECK_EQUAL(range.front().get(), range[0].get());
    BOOST_CHECK_EQUAL(range.back().get(), range[expected_size - 1].get());

    auto it = range.begin();
    auto it_copy = it;
    ++it;
    BOOST_CHECK(it != it_copy);
    --it;
    BOOST_CHECK(it == it_copy);
    it = range.begin();
    auto old_it = it++;
    BOOST_CHECK(old_it == range.begin());
    BOOST_CHECK(it == range.begin() + 1);
    old_it = it--;
    BOOST_CHECK(old_it == range.begin() + 1);
    BOOST_CHECK(it == range.begin());

    it = range.begin();
    it += 2;
    BOOST_CHECK(it == range.begin() + 2);
    it -= 2;
    BOOST_CHECK(it == range.begin());

    BOOST_CHECK(range.begin() < range.end());
    BOOST_CHECK(range.begin() <= range.end());
    BOOST_CHECK(range.end() > range.begin());
    BOOST_CHECK(range.end() >= range.begin());
    BOOST_CHECK(range.begin() == range.begin());

    BOOST_CHECK_EQUAL(range.begin()[0].get(), range[0].get());

    size_t count = 0;
    for (auto rit = range.end(); rit != range.begin();) {
        --rit;
        ++count;
    }
    BOOST_CHECK_EQUAL(count, expected_size);

    std::vector<value_type> collected;
    for (const auto& elem : range) {
        collected.push_back(elem);
    }
    BOOST_CHECK_EQUAL(collected.size(), expected_size);

    BOOST_CHECK_EQUAL(std::ranges::size(range), expected_size);

    it = range.begin();
    auto it2 = 1 + it;
    BOOST_CHECK(it2 == it + 1);
}

BOOST_AUTO_TEST_CASE(btck_transaction_tests)
{
    auto tx_data{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")};
    auto tx{Transaction{tx_data}};
    auto tx_data_2{hex_string_to_byte_vec("02000000000101904f4ee5c87d20090b642f116e458cd6693292ad9ece23e72f15fb6c05b956210500000000fdffffff02e2010000000000002251200839a723933b56560487ec4d67dda58f09bae518ffa7e148313c5696ac837d9f10060000000000002251205826bcdae7abfb1c468204170eab00d887b61ab143464a4a09e1450bdc59a3340140f26e7af574e647355830772946356c27e7bbc773c5293688890f58983499581be84de40be7311a14e6d6422605df086620e75adae84ff06b75ce5894de5e994a00000000")};
    auto tx2{Transaction{tx_data_2}};
    CheckHandle(tx, tx2);

    auto invalid_data = hex_string_to_byte_vec("012300");
    BOOST_CHECK_THROW(Transaction{invalid_data}, std::runtime_error);
    auto empty_data = hex_string_to_byte_vec("");
    BOOST_CHECK_THROW(Transaction{empty_data}, std::runtime_error);

    BOOST_CHECK_EQUAL(tx.CountOutputs(), 2);
    BOOST_CHECK_EQUAL(tx.CountInputs(), 1);
    BOOST_CHECK_EQUAL(tx.GetLocktime(), 510826);
    auto broken_tx_data{std::span<std::byte>{tx_data.begin(), tx_data.begin() + 10}};
    BOOST_CHECK_THROW(Transaction{broken_tx_data}, std::runtime_error);
    auto input{tx.GetInput(0)};
    BOOST_CHECK_EQUAL(input.GetSequence(), 0xfffffffe);
    auto output{tx.GetOutput(tx.CountOutputs() - 1)};
    BOOST_CHECK_EQUAL(output.Amount(), 42130042);
    auto script_pubkey{output.GetScriptPubkey()};
    {
        auto tx_new{Transaction{tx_data}};
        // This is safe, because we now use copy assignment
        TransactionOutput output = tx_new.GetOutput(tx_new.CountOutputs() - 1);
        ScriptPubkey script = output.GetScriptPubkey();

        TransactionOutputView output2 = tx_new.GetOutput(tx_new.CountOutputs() - 1);
        BOOST_CHECK_NE(output.get(), output2.get());
        BOOST_CHECK_EQUAL(output.Amount(), output2.Amount());
        TransactionOutput output3 = output2;
        BOOST_CHECK_NE(output3.get(), output2.get());
        BOOST_CHECK_EQUAL(output3.Amount(), output2.Amount());

        // Non-owned view
        ScriptPubkeyView script2 = output.GetScriptPubkey();
        BOOST_CHECK_NE(script.get(), script2.get());
        check_equal(script.ToBytes(), script2.ToBytes());

        // Non-owned to owned
        ScriptPubkey script3 = script2;
        BOOST_CHECK_NE(script3.get(), script2.get());
        check_equal(script3.ToBytes(), script2.ToBytes());
    }
    BOOST_CHECK_EQUAL(output.Amount(), 42130042);

    auto tx_roundtrip{Transaction{tx.ToBytes()}};
    check_equal(tx_roundtrip.ToBytes(), tx_data);

    // The following code is unsafe, but left here to show limitations of the
    // API, because we preserve the output view beyond the lifetime of the
    // transaction. The view type wrapper should make this clear to the user.
    // auto get_output = [&]() -> TransactionOutputView {
    //     auto tx{Transaction{tx_data}};
    //     return tx.GetOutput(0);
    // };
    // auto output_new = get_output();
    // BOOST_CHECK_EQUAL(output_new.Amount(), 20737411);

    int64_t total_amount{0};
    for (const auto output : tx.Outputs()) {
        total_amount += output.Amount();
    }
    BOOST_CHECK_EQUAL(total_amount, 62867453);

    auto amount = *(tx.Outputs() | std::ranges::views::filter([](const auto& output) {
                        return output.Amount() == 42130042;
                    }) |
                    std::views::transform([](const auto& output) {
                        return output.Amount();
                    })).begin();
    BOOST_REQUIRE(amount);
    BOOST_CHECK_EQUAL(amount, 42130042);

    CheckRange(tx.Outputs(), tx.CountOutputs());

    ScriptPubkey script_pubkey_roundtrip{script_pubkey.ToBytes()};
    check_equal(script_pubkey_roundtrip.ToBytes(), script_pubkey.ToBytes());
}

BOOST_AUTO_TEST_CASE(btck_script_pubkey)
{
    auto script_data{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")};
    std::vector<std::byte> script_data_2 = script_data;
    script_data_2.push_back(std::byte{0x51});
    ScriptPubkey script{script_data};
    ScriptPubkey script2{script_data_2};
    CheckHandle(script, script2);

    std::span<std::byte> empty_data{};
    ScriptPubkey empty_script{empty_data};
    CheckHandle(script, empty_script);
}

BOOST_AUTO_TEST_CASE(btck_transaction_output)
{
    ScriptPubkey script{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")};
    TransactionOutput output{script, 1};
    TransactionOutput output2{script, 2};
    CheckHandle(output, output2);
}

BOOST_AUTO_TEST_CASE(btck_transaction_input)
{
    Transaction tx{hex_string_to_byte_vec("020000000248c03e66fd371c7033196ce24298628e59ebefa00363026044e0f35e0325a65d000000006a473044022004893432347f39beaa280e99da595681ddb20fc45010176897e6e055d716dbfa022040a9e46648a5d10c33ef7cee5e6cf4b56bd513eae3ae044f0039824b02d0f44c012102982331a52822fd9b62e9b5d120da1d248558fac3da3a3c51cd7d9c8ad3da760efeffffffb856678c6e4c3c84e39e2ca818807049d6fba274b42af3c6d3f9d4b6513212d2000000006a473044022068bcedc7fe39c9f21ad318df2c2da62c2dc9522a89c28c8420ff9d03d2e6bf7b0220132afd752754e5cb1ea2fd0ed6a38ec666781e34b0e93dc9a08f2457842cf5660121033aeb9c079ea3e08ea03556182ab520ce5c22e6b0cb95cee6435ee17144d860cdfeffffff0260d50b00000000001976a914363cc8d55ea8d0500de728ef6d63804ddddbdc9888ac67040f00000000001976a914c303bdc5064bf9c9a8b507b5496bd0987285707988ac6acb0700")};
    TransactionInput input_0 = tx.GetInput(0);
    TransactionInput input_1 = tx.GetInput(1);
    CheckHandle(input_0, input_1);
    CheckRange(tx.Inputs(), tx.CountInputs());
    OutPoint point_0 = input_0.OutPoint();
    OutPoint point_1 = input_1.OutPoint();
    CheckHandle(point_0, point_1);

    WitnessStackView ws_0 = input_0.GetWitnessStack();
    BOOST_CHECK_EQUAL(ws_0.CountItems(), 0);
    BOOST_CHECK(ws_0.Items().empty());

    // P2PKH: DER sig + compressed pubkey push.
    BOOST_CHECK(input_0.GetScriptSig() == hex_string_to_byte_vec("473044022004893432347f39beaa280e99da595681ddb20fc45010176897e6e055d716dbfa022040a9e46648a5d10c33ef7cee5e6cf4b56bd513eae3ae044f0039824b02d0f44c012102982331a52822fd9b62e9b5d120da1d248558fac3da3a3c51cd7d9c8ad3da760e"));
    BOOST_CHECK(input_1.GetScriptSig() == hex_string_to_byte_vec("473044022068bcedc7fe39c9f21ad318df2c2da62c2dc9522a89c28c8420ff9d03d2e6bf7b0220132afd752754e5cb1ea2fd0ed6a38ec666781e34b0e93dc9a08f2457842cf5660121033aeb9c079ea3e08ea03556182ab520ce5c22e6b0cb95cee6435ee17144d860cd"));

    // P2WSH input: OP_0, sig, sig, redeem_script (0, 71, 71, 105 bytes); no scriptSig.
    Transaction segwit_tx{hex_string_to_byte_vec("010000000001011f97548fbbe7a0db7588a66e18d803d0089315aa7d4cc28360b6ec50ef36718a0100000000ffffffff02df1776000000000017a9146c002a686959067f4866b8fb493ad7970290ab728757d29f0000000000220020701a8d401c84fb13e6baf169d59684e17abd9fa216c8cc5b9fc63d622ff8c58d04004730440220565d170eed95ff95027a69b313758450ba84a01224e1f7f130dda46e94d13f8602207bdd20e307f062594022f12ed5017bbf4a055a06aea91c10110a0e3bb23117fc014730440220647d2dc5b15f60bc37dc42618a370b2a1490293f9e5c8464f53ec4fe1dfe067302203598773895b4b16d37485cbe21b337f4e4b650739880098c592553add7dd4355016952210375e00eb72e29da82b89367947f29ef34afb75e8654f6ea368e0acdfd92976b7c2103a1b26313f430c4b15bb1fdce663207659d8cac749a0e53d70eff01874496feff2103c96d495bfdd5ba4145e3e046fee45e84a8a48ad05bd8dbb395c011a32cf9f88053ae00000000")};
    TransactionInputView segwit_input = segwit_tx.GetInput(0);
    WitnessStackView ws = segwit_input.GetWitnessStack();
    BOOST_CHECK_EQUAL(ws.CountItems(), 4);
    BOOST_CHECK(ws.GetItem(0).empty());
    BOOST_CHECK(ws.GetItem(1) == hex_string_to_byte_vec("30440220565d170eed95ff95027a69b313758450ba84a01224e1f7f130dda46e94d13f8602207bdd20e307f062594022f12ed5017bbf4a055a06aea91c10110a0e3bb23117fc01"));
    BOOST_CHECK(ws.GetItem(2) == hex_string_to_byte_vec("30440220647d2dc5b15f60bc37dc42618a370b2a1490293f9e5c8464f53ec4fe1dfe067302203598773895b4b16d37485cbe21b337f4e4b650739880098c592553add7dd435501"));
    BOOST_CHECK(ws.GetItem(3) == hex_string_to_byte_vec("52210375e00eb72e29da82b89367947f29ef34afb75e8654f6ea368e0acdfd92976b7c2103a1b26313f430c4b15bb1fdce663207659d8cac749a0e53d70eff01874496feff2103c96d495bfdd5ba4145e3e046fee45e84a8a48ad05bd8dbb395c011a32cf9f88053ae"));
    auto items = ws.Items();
    BOOST_CHECK_EQUAL(items.size(), 4);
    for (size_t i = 0; i < items.size(); ++i) {
        BOOST_CHECK(items[i] == ws.GetItem(i));
    }
    WitnessStack owned_ws_0{ws_0};
    WitnessStack owned_ws{ws};
    CheckHandle(owned_ws_0, owned_ws);
    BOOST_CHECK(segwit_input.GetScriptSig().empty());
}

BOOST_AUTO_TEST_CASE(btck_precomputed_txdata) {
    auto tx_data{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")};
    auto tx{Transaction{tx_data}};
    auto tx_data_2{hex_string_to_byte_vec("02000000000101904f4ee5c87d20090b642f116e458cd6693292ad9ece23e72f15fb6c05b956210500000000fdffffff02e2010000000000002251200839a723933b56560487ec4d67dda58f09bae518ffa7e148313c5696ac837d9f10060000000000002251205826bcdae7abfb1c468204170eab00d887b61ab143464a4a09e1450bdc59a3340140f26e7af574e647355830772946356c27e7bbc773c5293688890f58983499581be84de40be7311a14e6d6422605df086620e75adae84ff06b75ce5894de5e994a00000000")};
    auto tx2{Transaction{tx_data_2}};
    auto precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/tx,
        /*spent_outputs=*/{},
    }};
    auto precomputed_txdata_2{PrecomputedTransactionData{
        /*tx_to=*/tx2,
        /*spent_outputs=*/{},
    }};
    CheckHandle(precomputed_txdata, precomputed_txdata_2);
}

BOOST_AUTO_TEST_CASE(btck_script_verify_tests)
{
    // BTCQ: P2MLDSA (witness v2) spend, mainnet transaction 9cd283006e565c562af8cd6ad02be65a6dc92fc55c68b57e5f17f79f528df008
    {
        const int64_t amount{498901414363};
        auto spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("52207a30571bfc36bfce8185af39908bb8436cb774f6d89b4350802085a83b56f80b")}};
        auto spending_tx{Transaction{hex_string_to_byte_vec("02000000000101fb83648f32f59abef07623df0f62ec58e361f008a9868e25a03dde765e2f81020100000000ffffffff0280eb9e080100000022522077a2704800f32929200e8377c1a95c145f04712b3a0e7e5fa2c8a7ca3510250dac803820730000002252207a30571bfc36bfce8185af39908bb8436cb774f6d89b4350802085a83b56f80b02fded0cdd293238ce5f6760653726f8c69414a45e8c90a7eb4a943c6a40a05153ae7ebd8254593f7d911e0d11bf3245db074f461331ef0e00535004d9d6cbf9349c195e8d425eb84cbfba45744dc200187cacf64a0a71309a2430389cd5af3c0bc1e43db7c5cd904a4a35338edad207f61d6365984a35feb23787cd9437dc98e416741c8217cb811aee5e6c9c6009e0e768558c82d627d753bdd658b5cf65d92b84cc86f81a622805a0448a9fa6d5a70aad17c91a64c074cac5156d1af954057790779e3f03e48e55852fb157df98c9955e309f2791ec217be8b9208a10916191879bd70573e3b847fc5e09e915cf902d391a9f614fc1d55f672e938004a91afe9450ab83e9cbbce6fe0617079b9b89229c8d7fb601452ca479b98a61e49e3798f0e8c7dc7c324130b66b4c5a84e69dd33fe64027df177ffd5f2890d4bee8eea7274d923a0710429fba6c694f6f6e604c01bc293605d107fafee77716b41892c87a656220dc508274cd33a5a954e2bd1d1e3c33e801a67d224af98e25517be5fa70627a92e63bded02181ec0bdeb63b0d6a307826f226a78b2958a7ebf9dd05416d7e7b47ce3a416b2054fd1a4a39e3cba2105d25f23a74849bb403aadee308c4121cbac15b8d9693cc36144cc23c02c011011b50c0b9d8819a2631a2784144f2f8afe5aa5ef4cfbf69574c48c3875eacca6a30b6bc3d951e68958f2116bfb47209f024e01704720089632299ea9411dbf6914aa1156193ff49146675e1c9251bd15dffb626eb5adfd64d6f0a5b4b86f099b1bf97cc52eb7a1f7758b221579ca447f05df489468aba8c432096de3348ec26666b9042a403a5d5a1da5f6419a1031536f5f7d2da0aa8cc52c040e0e5ddd6436fc81dd3acdec80588079e8f5a724e0bb154296615823dc3808876dfb7d59b27bf62822178a0277ae0259d6ab9d39c591b516d8c643b14239ce5407eb709db7336c901b34f44a2d3eccbb471e975829deffb23b8cde568f4a94ebdc1a2c9b94e50bd1e41edfc3f35c629f353715caf502ff1238505957334ce4224e1288470a42119eccf9767b0d49f632fe9c2bb18062ecd3c62957ccbb952acf9225563735e21c84bfaf651580274c0f4567853f6b507373c90ab99d847097319f3a0ebc156a2ab3500dc452ff8374149f1d86a8e251bcfc2286cc34005e8f5a37e718559c22cc96fbfbf7753361980d595bc42707dfd3785cfef24464331e34fcfdcd19aa71fc3e3df02c783804d881d54fb701d1bc42017456c0504dc45e726849b12ca2af979cd581c9b6284468901f7dd7453c5c1b0380a536f9a9c5b85d0b1f69aecc0437b18f890a7e3d0718b6c0e5142fd063b6958934d3aa37d801ed323579b6f5f3174ecbf9c780aef6570fdb4c6cf4bdb5bd9f7bc4580c81d0d0929a1d79639d25bad81cca925ad85d0a5d1aa2fe6ae026459aaf4b77707f43f90f202a3dcff0e3b06a7d71572b3722ef903b81020eaf636b91018e396eaabebc79d931606c438f326eaa89eb10f35ff28c1a9d5c05b846e034f3a135c59bd3750e06cc21f8295e4dbc4a9dbc466531d424109b8109bc805243c058e35fdb3cf66308e2fcb624565912dd49a0ba9d878e9011d74a9e685bfdaca3b6a75b8c085679ddef643634dfd2f30820a199ad13465679398103844a4fd2b3921609986a643e2e11c804061fd64d41814b078c7687ad35e07f467381ff88264cf83847acaaae27a55e6426deb53ae04fe874273ad444e92d808449a81cc471453bc5a7c2a0ee323dcd9dfd22d8e3de17e3228f72903e7150ada5f4b4114f294bc1f968fa0e20af68aa49ea2bec8b7f3aedaaf9aa23a8e056b866f27a3fc5d11459d2a41025641decce54f5fe053d5348a02b7914f538ddbc5d5087e8e3747e4af2f18475c9d132b42a2d44d7918cfe62fbadf38528d0606bc3f81e441b52e675c554f9db623a6aa5677129d9800d4b1887ba57c253e81af19003ffe539ad7a3c7953ab463663556e863758a40ddf1e84c166891ad12d5c43b89f34d9bbb09572dc0216d0368b90ab67dd880c5d9c2386101e9681b29b59410de131db2efa6f813e3c1980a60e47e219fc4cb9586c94f043f5b1f8a330fc2e5c2e622f67deb82319bc7efc316caa59c45b9ec36f9686ccb91c10050424904c836c89970b197d75971b098b3b08c70dfaf24957e10a984194b56d4009b4c701a07bdb9a21941278dd9de9c12add9e07df710ea3e744f20a897d55d928c6daee8a625af763277e352888f0f5c6bc380e6a5913fc1f529fcc16f3d2523a933d575d0b29c8fa50f27acce0730ac55e4e1cbb84e7510cf09248ce737a6a150a015428fc86b7ab09a86180c00a4438b012ae02c829c987caca8ade96db7fb112a0c8e08c709744aeeada99504e71a4edb81d26c4efdf9c25d93501d4bb02477ba15ae62e244c504d9682d615b3ef3fa0b2f962317138a9ced85554d11a59bb6d1af1ab54704cafe96e88ac4232c20f918173b054968aacfcc8284402e974216f32b286b11d5f6cebf8d6f98dd6f92d550a44b57cbfeab2712a51854182323eba9339cf13fc81ed321c29e1900f1a0df1db9fe0f93ee6ed48f0b7272946ffef8750adbfd452fdd387dfd391503420c8f6b7395c882a89d6e7296a6267cead4de03b18b6dcf00c80d33f84773130bb7079f6f53ae4c06019d7b4d469e186c4858c41ff6b8a888979023b6ebdb9d60e501875fb7746700bfe355917853b53e4d8d202ecb02f483e750bf08f4772fd961b8a59c4f02b15c982c65ff1ee4009ad5954688b5db473cf1143a442f9fdb552865fe2ab3d571c4349b9889305bdb7fef5b4612b6c42968c4957fc6f45b9648bbebf996e26bde331eba3cb2aa0315ea60cc0689f14dda53a551ebbea2a6f7e3b15cd547c9eee7d953e320040bea0a02d641ac1574c2481b698198eb2289b96bbff1043a1046dd61b922fb0f116b0b835fbf5c346cac7370b4c7b61e78ca1cab08ffcb332b233135100173aa4a19bdd996eab0450d9ebd03db509c0643ceba36f30b172a7037b90aaa4628a8410521beaf68e0712115979655ee99bd1eb93e6a588724e1c12456daef531e8a9cfddb5205eabe5c51e4a6f39349b16494543affd09fa716b675f47f87fec6824deddf36f3f9d1912d697d0fd65d6ad2f5fd9b7a270b15246c06a1abcb911fb00b80b2d95f260a930ce0f850a8a8da24a5174e14abbbbae6ae4add96d01784abf35916e1dbfe69e588bc7e6263cbb7152712aa8f3ce58e21e188450bba987c2f4a995cb9e6b8a7c2766ab4545c6faefc950a937138b70dfe4cf1e53ab8ebdc3308f4fbe0207b991d02497bf632910cfd6dee8887c2ea31494dcb6761b131ca3fccc8a2173168855417c7ff4f9d16478e586a330561c2db841333e74fcc863bc79058dab7a1a328e9152c6b914595af9dc058f82fe728fe2d8ecb4f3aa07bb2f349b9e85f841cd0398f27543a88ccf26459b1d309efdf16e4e7f6819cc905bcbd969536599ca42205e7e5af6a8e65d4e144d664011458a85c46d6a7bc18292828778b441594fec16a2cecd40b400fce2104013c9504cd693ffadf644dcabbb3043af2a7f2602cb6698352d968df2d50b7934c05b86a849ab54f4df4e6cb8a753a3172965fa6634cae923625d982f97d6dfc0828eec9949e8bace4d4333673a272d7a09e68070179e8329ae9f712f637e7443937c119aa7fd48dbccbd6f566e79b3ec93a6cd74211f85b389f9a839ab18ca9f1b3780fe9d9ef20aa378304496e74093f8aa25ec0131dd00244512ad0127e859a5558be49f44e4eb3c5423f991d06511cb6dbfda7842fba7a6bbf6bd873cce836a5372a21229d81a9e3e5dbc5061923d15b014cd02756791983b7db2c142d492ff0e979acea089bb85f1027ef15f6f9f7fa267e22bf449e6a00a3ce1bb30c12ed259cfcc2f978197eae2c2a43087b9805f7e6ffe5a26b6fb8c40bab4acd02d4014dc4f74c48d987184a5af5564c58341cfbb991972d408f66454eefe85ca9dd575700b420bf2845ec055e948dcf398c739631c7ff652c699d8e240e1781f40bb1e024bfaabbdb86633cae91c41f54f5ccba1814b7b1b8f2816763eb56a75939dd6094a5b90430258e977053fac1c133800ec302d53aefd897c02da575c42acbf1c96f13cfe38dfabb3add9aaf96e454dfeea236e18689299cdaced96e7054eb4683b3fbb4bf554dee8ee5a04399b60ef632dec8cd526ce72bc3558106297db70c1ad21ae8572e1d4dffec5114ac724b0e39c673077897ff31b8c3f503f8bd2efffbd0cad9b25f6f4aae539ee82e4b19c4022877db7415832161a4f036972509f8898c3043ce6c4621daacddb78fc943bb9c530e54b638c1835eb0af4e78317d60f7eb77c65f84eb7814772645ecced2eeb654f6ba22fadebbfb90313d7e5a2d5879ed2e030c2757359e846395e12992919d3bc173eb7b5d32a0bdf2149b9273399cf5f6543e969b2e292109bc0920d85ee8eb5a24182ba10fca93213d66d519d1490991bb613ece8b64296e61f1241345009d7da4f76787a392c266a70ba36a9eea6bbbf573b05f281555f5b51d1e2789a9adf843495697ecee07263094c1f2f911222669a2babdebf66086bdf90000000000000000000000000000000000000000000005070d141d21fda00789fc010cd38ca29619c1ff1fad013e744e4ecbea69b75976fcc2d3d626a8014c09aec0740fe729b838e01d73b16e7873fe565d66e1f21ba2530173f033b64760a1a83af89eea5bd2406b03f962b268cdc7d3d32f7b209ae7d3d980d5bb06df6ca73d34c899cfd8c58a8648c591892386db50fa2b24678e5a4f5f7f630723bbe10a5082a5357405574719f30e5d1d432e0bd7f1f5a392f10cf50d1d425669dca2f043620f8e4954c24d70ee3d9688535e60b10bc16415baebe822a65396a2196dc81a25e376f134daaca39105175c481da7188da0ab0c154f1706f0f955827070d8dd6021d56f8156aeaca1117ac9eea3952390a33d8bdbdced444e6cb119ffcb99f7b4b2a41dcbbd5fae711cbcaba26d1ed0e4997a25fd52f599b93a3d8d0c8d33dad2999eab6b49d121bfe5f06599697935bb9ba9cff030f9336199af2c48d09891e156860adec55e962ad2524347ba35518873d611f7bed353c4420328c360cefdb918a5c2943cfcef2fae3f185e5e42bdfd551611a1d7f2cbbf7336a78c150d8b4d190a5d12a5c63f4fa6bcecd3ec9b7e24876c618a4b4b28807a69b566d33168f530f5ec1365d79e8f8f25129a21f0a9eabd7eccc4f64a20fe07305a85be4e96af3e988a6063292f2529723e57c1118ec9845ea5a5e43ef81355ac5c899d150045bb9c899ca4d64f33be5d908f0e38888d292efa4a73df7a55863f7d9538cfc577bd424c0a2796f658e28d848db66d49daa399fd6e0ab63e4dab04db20655b6fa98972c9849e570bef895f6af1f5e60cf343d7037a627bfb91d822a22988156727aedc4b4f6f1fed46a8a0a88a842f8121035c5b3d6572cc75623a1436231ae10cb23897c68edb98f76d30a951bf668386ff97950ea7f41be27606e937a25e4d6d008dc8e2e8a4e1ffd47d48b5fb4d637ece51478fa6659afb0d7b44ddc6c7bb225e32b29e4efdac856f6218b7c035d71fb2540474acd4a1e707e79f1374d30d69ce19a764b1d1b03856ad35bd0906e602503987cc49fd328d4558a640c83c04b285332f05165653fb5e5644e52177a8269206043e7c7bc16be2e43758d005acbe94d90a5c74fe797dece63b5b6a9d6d12b43d85181554545f5130aad1ba299564a1a4739f62cd2c96d53d836895d715973a37deb14fc1d1a7e6c30de01d0607d35bd393c27feb4452cb313dc2a1596515b120a9c9f44c660b854f398cf01afba03aa5aa784b5da35b0fcaa09993646820bae664382c54a93ae4fb308b31ba77c9566103aa2e991571b32352c45b53826fb1e9bea5ac10ec3acc490397d5e87778714069ac7518ceb0d3236d5559d6cb9817e2428928a9c15697f0c4424ef70a09c48fd12c9bfcc53bc69d3fd9324333619614cef0cb042336bafd45ff35075983645aac90b907153469ebb0f780de5f9274027c6517f3bab4db1e83626bcf880d559134ebd98b68ecfdf46f0831c20c3b54c978c31f2db671b744b997c2f6e7de09a563112ad14eb20f18b277e765da076b3d3b4460b6e83cf56e079c010bb3188b018218704d92b3d9ff4f5a6cb80133e92ad0ca06bbcb9ecf1685fa073ec5687c5c7b6e6e1f7a4e44313863fdf2c6efe1015ad55a9f2cf26dd1b227a9cde9039ff948b189d35d749a8a55be7a7ae31d989320327aed85bd3beb21f411ae4e1ffa1ee6c1573738aa3bc0126fd690d49df7f5dfa096e85328ecbe889412f697a033c1e1e144eed9309fc2d482609b352815a4366dd945b681fb67e2213f76f9a7d07d44ce07bddeb3e6ecab66095a6da6b614dd10941f05f7eb36a10c469cdbfa5660d0953f4710157bf758d80f463804a3601b9a7d5ab6c59cfa175b284306b5836ee897d2840baa1cad6e0f56f0e2896f2a0b3291525babc9b23c2d256d6c5f4303c182fe17727061bc232de1166c0b9f1dbce573df19b169bc64cab69f9e4be6f5be92a37087d451205cb6db2019bbf52eeda6fce6d4958807ca211b2c273946bdbb0db876b57c153cb2e828c9fff326ff7a90931d342c35bddac6bddfa8ebc991bac1ad32530350a67013274e35ce8bcf89985ec0f0ae05364c6c6d237ee7c068dbf0783e4e8cfaefe93996e399bafa5c9ba20cf58bdbb9140646d7a90c5eb2121bad41237f362b95355a9629741e5cbbc927f86c748ff8cfa4d5fb39bef80c0d63e707c8a09a96b91bac94a13014943f8c7b4999dfffaf0b41bca214ed9d1de14f182c0c099d0527b5e2274d157e7d06222db37e46145e2c14b9951b5e39b58e5f8f7bdc8af953a7e0ba1f2210418a82cc56cfb7f98a84eed163a9fb5d508d14216bfb117fc40fe604d912852a567838ec76abf5360bcd325bff25a07467ed18ab6aa29f6f84cd0486122bb70251f49c50c4c926a85e869a95734d4f118fbcd5a3e8eca42f0128b774c4ee85d4d4f5632dc58a5048d97d4d57cf52d09f984c0ec1085e9b239158ba25eddcab58b122d5114caf24caf58721576304eed0f89da4bdbf9515817e683636f8fcc0bfd3c0f9ae69cf67cc4eadde18452cbac0f56dbde7120d99d18f5804f4447b6f509861368db16a82daa6e6fd8c6bb17e49839b8065dbd6fcf0f5643931e709c756fcc14cca4c6789577172aad456f5d6798cb4c3efaf35f422a016b1d8430dac261858a4f534152ea00ab8b28987a6997c40bb0831ac5ceb971c961a8d4066e45c1a629788c47fd27efbeac4f912d2f6426548a159b25123407ff534b66716927cd347a75aa0886c52d70662e1909d00000000")}};
        std::vector<TransactionOutput> spent_outputs;
        spent_outputs.emplace_back(spent_script_pubkey, amount);
        auto txdata{PrecomputedTransactionData{/*tx_to=*/spending_tx, /*spent_outputs=*/spent_outputs}};
        auto status{ScriptVerifyStatus::OK};
        BOOST_CHECK(spent_script_pubkey.Verify(amount, spending_tx, &txdata, 0, ScriptVerificationFlags::ALL, status));
        BOOST_CHECK(status == ScriptVerifyStatus::OK);
        // As for taproot, the signature commits to the amounts of the spent outputs, which are required.
        std::vector<TransactionOutput> wrong_amount_outputs;
        wrong_amount_outputs.emplace_back(spent_script_pubkey, amount - 1);
        auto wrong_amount_txdata{PrecomputedTransactionData{/*tx_to=*/spending_tx, /*spent_outputs=*/wrong_amount_outputs}};
        BOOST_CHECK(!spent_script_pubkey.Verify(amount - 1, spending_tx, &wrong_amount_txdata, 0, ScriptVerificationFlags::ALL, status));
        BOOST_CHECK(!spent_script_pubkey.Verify(amount, spending_tx, nullptr, 0, ScriptVerificationFlags::MLDSA, status));
        BOOST_CHECK(status == ScriptVerifyStatus::ERROR_SPENT_OUTPUTS_REQUIRED);
        // A different program under the same witness fails.
        auto other_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("52207a30571bfc36bfce8185af39908bb8436cb774f6d89b4350802085a83b56f80c")}};
        std::vector<TransactionOutput> other_outputs;
        other_outputs.emplace_back(other_script_pubkey, amount);
        auto other_txdata{PrecomputedTransactionData{/*tx_to=*/spending_tx, /*spent_outputs=*/other_outputs}};
        BOOST_CHECK(!other_script_pubkey.Verify(amount, spending_tx, &other_txdata, 0, ScriptVerificationFlags::ALL, status));
    }

    // Legacy transaction aca326a724eda9a461c10a876534ecd5ae7b27f10f26c3862fb996f80ea2d45d
    auto legacy_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("76a9144bfbaf6afb76cc5771bc6404810d1cc041a6933988ac")}};
    auto legacy_spending_tx{Transaction{hex_string_to_byte_vec("02000000013f7cebd65c27431a90bba7f796914fe8cc2ddfc3f2cbd6f7e5f2fc854534da95000000006b483045022100de1ac3bcdfb0332207c4a91f3832bd2c2915840165f876ab47c5f8996b971c3602201c6c053d750fadde599e6f5c4e1963df0f01fc0d97815e8157e3d59fe09ca30d012103699b464d1d8bc9e47d4fb1cdaa89a1c5783d68363c4dbc4b524ed3d857148617feffffff02836d3c01000000001976a914fc25d6d5c94003bf5b0c7b640a248e2c637fcfb088ac7ada8202000000001976a914fbed3d9b11183209a57999d54d59f67c019e756c88ac6acb0700")}};
    run_verify_test(
        /*spent_script_pubkey=*/legacy_spent_script_pubkey,
        /*spending_tx=*/legacy_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*amount=*/0,
        /*input_index=*/0,
        /*taproot=*/false);

    // Legacy transaction aca326a724eda9a461c10a876534ecd5ae7b27f10f26c3862fb996f80ea2d45d with precomputed_txdata
    auto legacy_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/legacy_spending_tx,
        /*spent_outputs=*/{},
    }};
    run_verify_test(
        /*spent_script_pubkey=*/legacy_spent_script_pubkey,
        /*spending_tx=*/legacy_spending_tx,
        /*precomputed_txdata=*/&legacy_precomputed_txdata,
        /*amount=*/0,
        /*input_index=*/0,
        /*taproot=*/false);

    // Segwit transaction 1a3e89644985fbbb41e0dcfe176739813542b5937003c46a07de1e3ee7a4a7f3
    auto segwit_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("0020701a8d401c84fb13e6baf169d59684e17abd9fa216c8cc5b9fc63d622ff8c58d")}};
    auto segwit_spending_tx{Transaction{hex_string_to_byte_vec("010000000001011f97548fbbe7a0db7588a66e18d803d0089315aa7d4cc28360b6ec50ef36718a0100000000ffffffff02df1776000000000017a9146c002a686959067f4866b8fb493ad7970290ab728757d29f0000000000220020701a8d401c84fb13e6baf169d59684e17abd9fa216c8cc5b9fc63d622ff8c58d04004730440220565d170eed95ff95027a69b313758450ba84a01224e1f7f130dda46e94d13f8602207bdd20e307f062594022f12ed5017bbf4a055a06aea91c10110a0e3bb23117fc014730440220647d2dc5b15f60bc37dc42618a370b2a1490293f9e5c8464f53ec4fe1dfe067302203598773895b4b16d37485cbe21b337f4e4b650739880098c592553add7dd4355016952210375e00eb72e29da82b89367947f29ef34afb75e8654f6ea368e0acdfd92976b7c2103a1b26313f430c4b15bb1fdce663207659d8cac749a0e53d70eff01874496feff2103c96d495bfdd5ba4145e3e046fee45e84a8a48ad05bd8dbb395c011a32cf9f88053ae00000000")}};
    run_verify_test(
        /*spent_script_pubkey=*/segwit_spent_script_pubkey,
        /*spending_tx=*/segwit_spending_tx,
        /*precomputed_txdata=*/nullptr,
        /*amount=*/18393430,
        /*input_index=*/0,
        /*taproot=*/false);

    // Segwit transaction 1a3e89644985fbbb41e0dcfe176739813542b5937003c46a07de1e3ee7a4a7f3 with precomputed_txdata
    auto segwit_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/segwit_spending_tx,
        /*spent_outputs=*/{},
    }};
    run_verify_test(
        /*spent_script_pubkey=*/segwit_spent_script_pubkey,
        /*spending_tx=*/segwit_spending_tx,
        /*precomputed_txdata=*/&segwit_precomputed_txdata,
        /*amount=*/18393430,
        /*input_index=*/0,
        /*taproot=*/false);

    // Taproot transaction 33e794d097969002ee05d336686fc03c9e15a597c1b9827669460fac98799036
    auto taproot_spent_script_pubkey{ScriptPubkey{hex_string_to_byte_vec("5120339ce7e165e67d93adb3fef88a6d4beed33f01fa876f05a225242b82a631abc0")}};
    auto taproot_spending_tx{Transaction{hex_string_to_byte_vec("01000000000101d1f1c1f8cdf6759167b90f52c9ad358a369f95284e841d7a2536cef31c0549580100000000fdffffff020000000000000000316a2f49206c696b65205363686e6f7272207369677320616e6420492063616e6e6f74206c69652e204062697462756734329e06010000000000225120a37c3903c8d0db6512e2b40b0dffa05e5a3ab73603ce8c9c4b7771e5412328f90140a60c383f71bac0ec919b1d7dbc3eb72dd56e7aa99583615564f9f99b8ae4e837b758773a5b2e4c51348854c8389f008e05029db7f464a5ff2e01d5e6e626174affd30a00")}};
    std::vector<TransactionOutput> taproot_spent_outputs;
    taproot_spent_outputs.emplace_back(taproot_spent_script_pubkey, 88480);
    auto taproot_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/taproot_spending_tx,
        /*spent_outputs=*/taproot_spent_outputs,
    }};
    run_verify_test(
        /*spent_script_pubkey=*/taproot_spent_script_pubkey,
        /*spending_tx=*/taproot_spending_tx,
        /*precomputed_txdata=*/&taproot_precomputed_txdata,
        /*amount=*/88480,
        /*input_index=*/0,
        /*taproot=*/true);

    // Two-input taproot transaction e8e8320f40c31ed511570e9cdf1d241f8ec9a5cc392e6105240ac8dbea2098de
    auto taproot2_spent_script_pubkey0{ScriptPubkey{hex_string_to_byte_vec("5120b7da80f57e36930b0515eb09293e25858d13e6b91fee6184943f5a584cb4248e")}};
    auto taproot2_spent_script_pubkey1{ScriptPubkey{hex_string_to_byte_vec("5120ab78e077d062e7b8acd7063668b4db5355a1b5d5fd2a46a8e98e62e5e63fab77")}};
    auto taproot2_spending_tx{Transaction{hex_string_to_byte_vec("02000000000102c0f01ead18750892c84b1d4f595149ad38f16847df1fbf490e235b3b78c1f98a0100000000ffffffff456764a19c2682bf5b1567119f06a421849ad1664cf42b5ef95b69d6e2159e9d0000000000ffffffff022202000000000000225120b6c0c2a8ee25a2ae0322ab7f1a06f01746f81f6b90d179c3c2a51a356e6188f1d70e020000000000225120b7da80f57e36930b0515eb09293e25858d13e6b91fee6184943f5a584cb4248e0141933fdc49eb1af1f08ed1e9cf5559259309a8acd25ff1e6999b6955124438aef4fceaa4e6a5f85286631e24837329563595bc3cf4b31e1c687442abb01c4206818101401c9620faf1e8c84187762ad14d04ae3857f59a2f03f1dcbb99290e16dfc572a63b4ea435780a5787af59beb5742fd71cda8a95381517a1ff14b4c67996c4bf8100000000")}};
    std::vector<TransactionOutput> taproot2_spent_outputs;
    taproot2_spent_outputs.emplace_back(taproot2_spent_script_pubkey0, 546);
    taproot2_spent_outputs.emplace_back(taproot2_spent_script_pubkey1, 135125);
    auto taproot2_precomputed_txdata{PrecomputedTransactionData{
        /*tx_to=*/taproot2_spending_tx,
        /*spent_outputs=*/taproot2_spent_outputs,
    }};
    run_verify_test(
        /*spent_script_pubkey=*/taproot2_spent_script_pubkey0,
        /*spending_tx=*/taproot2_spending_tx,
        /*precomputed_txdata=*/&taproot2_precomputed_txdata,
        /*amount=*/546,
        /*input_index=*/0,
        /*taproot=*/true);
    run_verify_test(
        /*spent_script_pubkey=*/taproot2_spent_script_pubkey1,
        /*spending_tx=*/taproot2_spending_tx,
        /*precomputed_txdata=*/&taproot2_precomputed_txdata,
        /*amount=*/135125,
        /*input_index=*/1,
        /*taproot=*/true);
}

BOOST_AUTO_TEST_CASE(logging_tests)
{
    btck_LoggingOptions logging_options = {
        .log_timestamps = true,
        .log_time_micros = true,
        .log_threadnames = false,
        .log_sourcelocations = false,
        .always_print_category_levels = true,
    };

    logging_set_options(logging_options);
    logging_set_level_category(LogCategory::BENCH, LogLevel::TRACE_LEVEL);
    logging_disable_category(LogCategory::BENCH);
    logging_enable_category(LogCategory::VALIDATION);
    logging_disable_category(LogCategory::VALIDATION);

    // Check that connecting, connecting another, and then disconnecting and connecting a logger again works.
    {
        logging_set_level_category(LogCategory::KERNEL, LogLevel::TRACE_LEVEL);
        logging_enable_category(LogCategory::KERNEL);
        Logger logger{std::make_unique<TestLog>()};
        Logger logger_2{std::make_unique<TestLog>()};
    }
    Logger logger{std::make_unique<TestLog>()};
}

BOOST_AUTO_TEST_CASE(btck_chainparams_tests)
{
    ChainParams params_signet{ChainType::SIGNET};
    ChainParams params_signet_challenge{hex_string_to_byte_vec("51")};
    CheckHandle(params_signet, params_signet_challenge);
}

BOOST_AUTO_TEST_CASE(btck_context_tests)
{
    { // test default context
        Context context{};
        Context context2{};
        CheckHandle(context, context2);
    }

    { // test with context options, but not options set
        ContextOptions options{};
        Context context{options};
    }

    { // test with context options
        ContextOptions options{};
        ChainParams params{ChainType::MAINNET};
        ChainParams regtest_params{ChainType::REGTEST};
        CheckHandle(params, regtest_params);
        options.SetChainParams(params);
        options.SetNotifications(std::make_shared<TestKernelNotifications>());
        Context context{options};
    }
}

BOOST_AUTO_TEST_CASE(btck_block_header_tests)
{
    // Block header format: version(4) + prev_hash(32) + merkle_root(32) + timestamp(4) + bits(4) + nonce(4) = 80 bytes
    BlockHeader header_0{hex_string_to_byte_vec("00e07a26beaaeee2e71d7eb19279545edbaf15de0999983626ec00000000000000000000579cf78b65229bfb93f4a11463af2eaa5ad91780f27f5d147a423bea5f7e4cdf2a47e268b4dd01173a9662ee")};
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(header_0.Hash().ToBytes()), "00000000000000000000325c7e14a4ee3b4fcb2343089a839287308a0ddbee4f");
    BlockHeader header_1{hex_string_to_byte_vec("00c00020e7cb7b4de21d26d55bd384017b8bb9333ac3b2b55bed00000000000000000000d91b4484f801b99f03d36b9d26cfa83420b67f81da12d7e6c1e7f364e743c5ba9946e268b4dd011799c8533d")};
    CheckHandle(header_0, header_1);

    // Test all header field accessors using mainnet block 1
    auto mainnet_block_1_header = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299");
    BlockHeader header{mainnet_block_1_header};
    BOOST_CHECK_EQUAL(header.Version(), 1);
    BOOST_CHECK_EQUAL(header.Timestamp(), 1231469665);
    BOOST_CHECK_EQUAL(header.Bits(), 0x1d00ffff);
    BOOST_CHECK_EQUAL(header.Nonce(), 2573394689);
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(header.Hash().ToBytes()), "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048");
    auto prev_hash = header.PrevHash();
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(prev_hash.ToBytes()), "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");

    // Test round-trip serialization of block header
    auto header_roundtrip{BlockHeader{header.ToBytes()}};
    check_equal(header_roundtrip.ToBytes(), mainnet_block_1_header);

    auto raw_block = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000");
    Block block{raw_block};
    BlockHeader block_header{block.GetHeader()};
    BOOST_CHECK_EQUAL(block_header.Version(), 1);
    BOOST_CHECK_EQUAL(block_header.Timestamp(), 1231469665);
    BOOST_CHECK_EQUAL(block_header.Bits(), 0x1d00ffff);
    BOOST_CHECK_EQUAL(block_header.Nonce(), 2573394689);
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(block_header.Hash().ToBytes()), "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048");

    // Verify header from block serializes to first 80 bytes of raw block
    auto block_header_bytes = block_header.ToBytes();
    BOOST_CHECK_EQUAL(block_header_bytes.size(), 80);
    check_equal(block_header_bytes, std::span<const std::byte>(raw_block.data(), 80));
}

BOOST_AUTO_TEST_CASE(btck_block)
{
    Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    Block block_100{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[100])};
    CheckHandle(block, block_100);
    Block block_tx{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[205])};
    CheckRange(block_tx.Transactions(), block_tx.CountTransactions());
    auto transactions{block_tx.Transactions()};
    auto transactions_copy{transactions};
    BOOST_CHECK(transactions.begin() == transactions_copy.begin());
    BOOST_CHECK(transactions.begin() == block_tx.Transactions().begin());
    auto transaction_it{transactions.begin()};
    BOOST_CHECK((*transaction_it).Txid() == block_tx.GetTransaction(0).Txid());
    auto invalid_data = hex_string_to_byte_vec("012300");
    BOOST_CHECK_THROW(Block{invalid_data}, std::runtime_error);
    auto empty_data = hex_string_to_byte_vec("");
    BOOST_CHECK_THROW(Block{empty_data}, std::runtime_error);
}

Context create_context(std::shared_ptr<TestKernelNotifications> notifications, ChainType chain_type, std::shared_ptr<TestValidationInterface> validation_interface = nullptr)
{
    ContextOptions options{};
    ChainParams params{chain_type};
    options.SetChainParams(params);
    options.SetNotifications(notifications);
    if (validation_interface) {
        options.SetValidationInterface(validation_interface);
    }
    auto context{Context{options}};
    return context;
}

BOOST_AUTO_TEST_CASE(btck_chainman_tests)
{
    Logger logger{std::make_unique<TestLog>()};
    auto test_directory{TestDirectory{"chainman_test_bitcoin_kernel"}};

    { // test with default context
        Context context{};
        ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
        ChainMan chainman{context, chainman_opts};
    }

    { // test with default context options
        ContextOptions options{};
        Context context{options};
        ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
        ChainMan chainman{context, chainman_opts};
    }
    { // null or empty data_directory or blocks_directory are not allowed
        Context context{};
        auto valid_dir{PathToString(test_directory.m_directory)};
        std::vector<std::pair<std::string_view, std::string_view>> illegal_cases{
            {"", valid_dir},
            {valid_dir, {nullptr, 0}},
            {"", ""},
            {{nullptr, 0}, {nullptr, 0}},
        };
        for (auto& [data_dir, blocks_dir] : illegal_cases) {
            BOOST_CHECK_THROW(ChainstateManagerOptions(context, data_dir, blocks_dir),
                              std::runtime_error);
        };
    }

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::MAINNET)};

    ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};
    chainman_opts.SetWorkerThreads(4);
    BOOST_CHECK(!chainman_opts.SetDatabaseCacheBytes(4_MiB - 1));
    if constexpr (sizeof(void*) == 4) BOOST_CHECK(!chainman_opts.SetDatabaseCacheBytes(2_GiB));
    BOOST_CHECK(chainman_opts.SetDatabaseCacheBytes(4_MiB));
    BOOST_CHECK(!chainman_opts.SetWipeDbs(/*wipe_block_tree=*/true, /*wipe_chainstate=*/false));
    BOOST_CHECK(chainman_opts.SetWipeDbs(/*wipe_block_tree=*/true, /*wipe_chainstate=*/true));
    BOOST_CHECK(chainman_opts.SetWipeDbs(/*wipe_block_tree=*/false, /*wipe_chainstate=*/true));
    BOOST_CHECK(chainman_opts.SetWipeDbs(/*wipe_block_tree=*/false, /*wipe_chainstate=*/false));
    ChainMan chainman{context, chainman_opts};
}

std::unique_ptr<ChainMan> create_chainman(TestDirectory& test_directory,
                                          bool reindex,
                                          bool wipe_chainstate,
                                          bool block_tree_db_in_memory,
                                          bool chainstate_db_in_memory,
                                          Context& context)
{
    ChainstateManagerOptions chainman_opts{context, PathToString(test_directory.m_directory), PathToString(test_directory.m_directory / "blocks")};

    if (reindex) {
        chainman_opts.SetWipeDbs(/*wipe_block_tree=*/reindex, /*wipe_chainstate=*/reindex);
    }
    if (wipe_chainstate) {
        chainman_opts.SetWipeDbs(/*wipe_block_tree=*/false, /*wipe_chainstate=*/wipe_chainstate);
    }
    if (block_tree_db_in_memory) {
        chainman_opts.UpdateBlockTreeDbInMemory(block_tree_db_in_memory);
    }
    if (chainstate_db_in_memory) {
        chainman_opts.UpdateChainstateDbInMemory(chainstate_db_in_memory);
    }

    auto chainman{std::make_unique<ChainMan>(context, chainman_opts)};
    return chainman;
}

void chainman_reindex_test(TestDirectory& test_directory)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::MAINNET)};
    auto chainman{create_chainman(
        test_directory, /*reindex=*/true, /*wipe_chainstate=*/false,
        /*block_tree_db_in_memory=*/false, /*chainstate_db_in_memory=*/false, context)};

    std::vector<std::string> import_files;
    BOOST_CHECK(chainman->ImportBlocks(import_files));

    // Sanity check some block retrievals
    auto chain{chainman->GetChain()};
    BOOST_CHECK_THROW(chain.GetByHeight(1000), std::runtime_error);
    auto genesis_index{chain.Entries().front()};
    BOOST_CHECK(!genesis_index.GetPrevious());
    auto genesis_block_raw{chainman->ReadBlock(genesis_index).value().ToBytes()};
    auto first_index{chain.GetByHeight(0)};
    auto first_block_raw{chainman->ReadBlock(genesis_index).value().ToBytes()};
    check_equal(genesis_block_raw, first_block_raw);
    auto height{first_index.GetHeight()};
    BOOST_CHECK_EQUAL(height, 0);

    auto next_index{chain.GetByHeight(first_index.GetHeight() + 1)};
    BOOST_CHECK(chain.Contains(next_index));
    auto next_block_data{chainman->ReadBlock(next_index).value().ToBytes()};
    auto tip_index{chain.Entries().back()};
    auto tip_block_data{chainman->ReadBlock(tip_index).value().ToBytes()};
    auto second_index{chain.GetByHeight(1)};
    auto second_block{chainman->ReadBlock(second_index).value()};
    auto second_block_data{second_block.ToBytes()};
    auto second_height{second_index.GetHeight()};
    BOOST_CHECK_EQUAL(second_height, 1);
    check_equal(next_block_data, tip_block_data);
    check_equal(next_block_data, second_block_data);

    auto second_hash{second_index.GetHash()};
    auto another_second_index{chainman->GetBlockTreeEntry(second_hash)};
    BOOST_CHECK(another_second_index);
    auto another_second_height{another_second_index->GetHeight()};
    auto second_block_hash{second_block.GetHash()};
    check_equal(second_block_hash.ToBytes(), second_hash.ToBytes());
    BOOST_CHECK_EQUAL(second_height, another_second_height);
}

void chainman_reindex_chainstate_test(TestDirectory& test_directory)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::MAINNET)};
    auto chainman{create_chainman(
        test_directory, /*reindex=*/false, /*wipe_chainstate=*/true,
        /*block_tree_db_in_memory=*/false, /*chainstate_db_in_memory=*/false, context)};

    std::vector<std::string> import_files;
    import_files.push_back(PathToString(test_directory.m_directory / "blocks" / "blk00000.dat"));
    BOOST_CHECK(chainman->ImportBlocks(import_files));
}

void chainman_mainnet_validation_test(TestDirectory& test_directory)
{
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto validation_interface{std::make_shared<TestValidationInterface>()};
    auto context{create_context(notifications, ChainType::MAINNET, validation_interface)};
    auto chainman{create_chainman(
        test_directory, /*reindex=*/false, /*wipe_chainstate=*/false,
        /*block_tree_db_in_memory=*/false, /*chainstate_db_in_memory=*/false, context)};

    // BTCQ mainnet block 1 (merge-mined: the header is followed by its AuxPoW)
    auto raw_block = hex_string_to_byte_vec("000100202b8ad666ff34abb92b93154a907108a47407a0a39f60827be099cc82000000003df42bcaeaaec9f4bd4204b11b887ddacde6eb25cc89510819d0cfd6d69c4803a2fb276b69020c1a0000000001000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4e03d5f70e2cfabe6d6d9a2e25fa0fd31b6876d9ea231f9f9d15d2fa806ffcdcff4e3935b469600f16c200040000000000000f2f5736353720616d6167692d6d6d2f0c000000080000000000030fb9ffffffff02b047b712000000001600145a9afc7c0db62b2003a828d9fed6a026dc999edf0000000000000000266a24aa21a9edf0d6087da2d565acddc961697eecc6f14a52efdfd57900c929b14c3ea0005ccf0000000000000000000000000000000000000000000000000000000000000000000000000d03ee0ddd2b858d05f88444bebc4791233e3612d1aa1bb3202dd8de28bd18cde02120707da9e0f89c2de3f8e6e2b917ff8e02e0688cdf20a0893d1fa0e2f98fa76c17b8fdc138316e75e5aed74c95247d8929f8a6b462b06d33fbb90e4538aa621229eace401398da871b08abac9f360acc52be1e848018a1ca539ecec670c15e4c4db9fec8d4a23e0d57a6974e3db3a97118fc63f86c638cac2e4ff91dbcb9227e50d3e64581045b7c84f788c7f6a55a61b8b9c2637bc9517982cec92ba02cc5e98d3b6f4ee41ea364924e831b7546778f9a7a47c96a410666ee075748982c00ca248a3abe218d1d615e07187a42da2c6f93336cec23ed05a356e9d1d7f73405f18523438b780d0c57ee4ba72866cdce885cbffff741bf981ae4e2fdcfa832507b5e58f309e45bf16c9590da2451fa596e97ddfc4020588ce915e13c868d23c520fb4ca23d091236891828b65769da48b24dd37f613c256a62334eee862763bc6189ce8b0f8d8e7453e8c477b1cb9f298c0a05a855abe87927f8b6e55cdf948b9206b800c0b545a1fab78aaa5bfc4d3ca9fe294019e942ef1cd0f6aee6194dc2000000000a0000000000000000000000000000000000000000000000000000000000000000e2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf97d24db2bfa41474bfb2f877d688fac5faa5e10a2808cf9de307370b93352e54894857d3e08918f70395d9206410fbfa942f1a889aa5ab8188ec33c2f6e207dc719bf1203d3bf48393c69cc25598914bb9e0d302f363d9825dba0b9fb959ca33be5902239f5e5c3f8bbccc58367ea7cadc93b5455a65511a517e793db31611ce88115fd7c626afa5490fb5c66e2371df05e35891b4665c8406967134206d1746a49dc69a33881282d3154e1adb0c49645b94fe12c303d910bed5d611283d7e827835725b33c8c8613e2c008752b4b1c745f28c2f0ae699724161c2942ddec575b306ac4903e4faf1248844101a0f43350760bfc65aa23e0571225255abc4be7dc3501000000e06f21cec6057baf7270b026a351effed442c4f2e1676e2d3b0000000000000000000028a28f90640ef033ae7338874675049fb6286a3d83859fbdc0c7e0fe38161f6ab9fb276b09170217704563a701020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff025100feffffff0200f2052a0100000022522082a6e915e47599af427fab034def9f2b586c41f5e0b8e9ba07af0720f5ba9e3e0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000");
    Block block{raw_block};
    BlockHeader header{block.GetHeader()};
    TransactionView tx{block.GetTransaction(block.CountTransactions() - 1)};
    BOOST_CHECK_EQUAL(byte_span_to_hex_string_reversed(tx.Txid().ToBytes()), "03489cd6d6cfd019085189cc25ebe6cdda7d881bb10442bdf4c9aeeaca2bf43d");
    BOOST_CHECK_EQUAL(header.Version(), 0x20000100);
    BOOST_CHECK_EQUAL(header.Timestamp(), 1797782434);
    BOOST_CHECK_EQUAL(header.Bits(), 0x1a0c0269);
    BOOST_CHECK_EQUAL(header.Nonce(), 0);
    BOOST_CHECK_EQUAL(tx.CountInputs(), 1);
    Transaction tx2 = tx;
    BOOST_CHECK_EQUAL(tx2.CountInputs(), 1);
    for (auto transaction : block.Transactions()) {
        BOOST_CHECK_EQUAL(transaction.CountInputs(), 1);
    }
    auto output_counts = *(block.Transactions() | std::views::transform([](const auto& tx) {
                               return tx.CountOutputs();
                           })).begin();
    BOOST_CHECK_EQUAL(output_counts, 2); // BTCQ: reward and witness commitment

    validation_interface->m_expected_valid_block.emplace(raw_block);
    auto ser_block{block.ToBytes()};
    check_equal(ser_block, raw_block);
    bool new_block = false;
    BOOST_CHECK(chainman->ProcessBlock(block, &new_block));
    BOOST_CHECK(new_block);

    validation_interface->m_expected_valid_block = std::nullopt;
    new_block = false;
    Block invalid_block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[REGTEST_BLOCK_DATA.size() - 1])};
    BOOST_CHECK(!chainman->ProcessBlock(invalid_block, &new_block));
    BOOST_CHECK(!new_block);

    auto chain{chainman->GetChain()};
    BOOST_CHECK_EQUAL(chain.Height(), 1);
    auto tip{chain.Entries().back()};
    auto read_block{chainman->ReadBlock(tip)};
    BOOST_REQUIRE(read_block);
    check_equal(read_block.value().ToBytes(), raw_block);

    // Check that we can read the previous block
    BlockTreeEntry tip_2{*tip.GetPrevious()};
    Block read_block_2{*chainman->ReadBlock(tip_2)};
    BOOST_CHECK_EQUAL(chainman->ReadBlockSpentOutputs(tip_2).Count(), 0);
    BOOST_CHECK_EQUAL(chainman->ReadBlockSpentOutputs(tip).Count(), 0);

    // It should be an error if we go another block back, since the genesis has no ancestor
    BOOST_CHECK(!tip_2.GetPrevious());

    // If we try to validate it again, it should be a duplicate
    BOOST_CHECK(chainman->ProcessBlock(block, &new_block));
    BOOST_CHECK(!new_block);
}

BOOST_AUTO_TEST_CASE(btck_check_block_context_free)
{
    constexpr size_t MERKLE_ROOT_OFFSET{4 + 32};
    constexpr size_t NBITS_OFFSET{4 + 32 + 32 + 4};
    constexpr size_t COINBASE_PREVOUT_N_OFFSET{4 + 32 + 32 + 4 + 4 + 4 + 1 + 4 + 1 + 32};

    // Mainnet block 1
    auto raw_block = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000");

    // Context-free block checks still need consensus params for the optional
    // proof-of-work validation path.
    ChainParams mainnet_params{ChainType::MAINNET};
    auto consensus_params = mainnet_params.GetConsensusParams();

    Block block{raw_block};
    BlockValidationState state;

    BOOST_CHECK(block.Check(consensus_params, BlockCheckFlags::BASE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    BOOST_CHECK(block.Check(consensus_params, BlockCheckFlags::ALL, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    auto bad_merkle_block_data = raw_block;
    bad_merkle_block_data[MERKLE_ROOT_OFFSET] ^= std::byte{0x01};
    Block bad_merkle_block{bad_merkle_block_data};

    BOOST_CHECK(!bad_merkle_block.Check(consensus_params, BlockCheckFlags::MERKLE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::MUTATED);

    BOOST_CHECK(bad_merkle_block.Check(consensus_params, BlockCheckFlags::BASE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    auto bad_pow_block_data = raw_block;
    bad_pow_block_data[NBITS_OFFSET + 3] = std::byte{0x1c};
    Block bad_pow_block{bad_pow_block_data};

    BOOST_CHECK(!bad_pow_block.Check(consensus_params, BlockCheckFlags::POW, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::INVALID_HEADER);

    BOOST_CHECK(bad_pow_block.Check(consensus_params, BlockCheckFlags::MERKLE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);

    auto bad_base_block_data = raw_block;
    bad_base_block_data[COINBASE_PREVOUT_N_OFFSET] = std::byte{0x00};
    Block bad_base_block{bad_base_block_data};

    BOOST_CHECK(!bad_base_block.Check(consensus_params, BlockCheckFlags::BASE, state));
    BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::CONSENSUS);

    // Test with invalid truncated block data.
    auto truncated_block_data = hex_string_to_byte_vec("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299");
    BOOST_CHECK_EXCEPTION(Block{truncated_block_data}, std::runtime_error,
                          HasReason{"failed to instantiate btck object"});
}

BOOST_AUTO_TEST_CASE(btck_chainman_mainnet_tests)
{
    auto test_directory{TestDirectory{"mainnet_test_bitcoin_kernel"}};
    chainman_mainnet_validation_test(test_directory);
    chainman_reindex_test(test_directory);
    chainman_reindex_chainstate_test(test_directory);
}

BOOST_AUTO_TEST_CASE(btck_block_hash_tests)
{
    std::array<std::byte, 32> test_hash;
    std::array<std::byte, 32> test_hash_2;
    for (int i = 0; i < 32; ++i) {
        test_hash[i] = static_cast<std::byte>(i);
        test_hash_2[i] = static_cast<std::byte>(i + 1);
    }
    BlockHash block_hash{test_hash};
    BlockHash block_hash_2{test_hash_2};
    BOOST_CHECK(block_hash != block_hash_2);
    BOOST_CHECK(block_hash == block_hash);
    CheckHandle(block_hash, block_hash_2);
}

BOOST_AUTO_TEST_CASE(btck_block_tree_entry_tests)
{
    auto test_directory{TestDirectory{"block_tree_entry_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto chainman{create_chainman(
        test_directory,
        /*reindex=*/false,
        /*wipe_chainstate=*/false,
        /*block_tree_db_in_memory=*/true,
        /*chainstate_db_in_memory=*/true,
        context)};

    // Process a couple of blocks
    for (size_t i{0}; i < 3; i++) {
        Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
        bool new_block{false};
        chainman->ProcessBlock(block, &new_block);
        BOOST_CHECK(new_block);
    }

    auto chain{chainman->GetChain()};
    auto entry_0{chain.GetByHeight(0)};
    auto entry_1{chain.GetByHeight(1)};
    auto entry_2{chain.GetByHeight(2)};

    // Test inequality
    BOOST_CHECK(entry_0 != entry_1);
    BOOST_CHECK(entry_1 != entry_2);
    BOOST_CHECK(entry_0 != entry_2);

    // Test equality with same entry
    BOOST_CHECK(entry_0 == chain.GetByHeight(0));
    BOOST_CHECK(entry_0 == BlockTreeEntry{entry_0});
    BOOST_CHECK(entry_1 == entry_1);

    // Test GetPrevious
    auto prev{entry_1.GetPrevious()};
    BOOST_CHECK(prev.has_value());
    BOOST_CHECK(prev.value() == entry_0);

    // Test GetAncestor
    BOOST_CHECK(entry_2.GetAncestor(2) == entry_2);
    BOOST_CHECK(entry_2.GetAncestor(1) == entry_1);
    BOOST_CHECK(entry_2.GetAncestor(0) == entry_0);
}

BOOST_AUTO_TEST_CASE(btck_chainman_in_memory_tests)
{
    auto in_memory_test_directory{TestDirectory{"in-memory_test_bitcoin_kernel"}};

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto chainman{create_chainman(
        in_memory_test_directory, /*reindex=*/false, /*wipe_chainstate=*/false,
        /*block_tree_db_in_memory=*/true, /*chainstate_db_in_memory=*/true, context)};

    for (auto& raw_block : REGTEST_BLOCK_DATA) {
        Block block{hex_string_to_byte_vec(raw_block)};
        bool new_block{false};
        chainman->ProcessBlock(block, &new_block);
        BOOST_CHECK(new_block);
    }

    BOOST_CHECK(fs::exists(in_memory_test_directory.m_directory / "blocks"));
    BOOST_CHECK(!fs::exists(in_memory_test_directory.m_directory / "blocks" / "index"));
    BOOST_CHECK(!fs::exists(in_memory_test_directory.m_directory / "chainstate"));

    BOOST_CHECK(context.interrupt());
}

BOOST_AUTO_TEST_CASE(btck_chainman_regtest_tests)
{
    auto test_directory{TestDirectory{"regtest_test_bitcoin_kernel"}};

    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};

    {
        auto chainman{create_chainman(
            test_directory, /*reindex=*/false, /*wipe_chainstate=*/false,
            /*block_tree_db_in_memory=*/false, /*chainstate_db_in_memory=*/false, context)};
        for (const auto& data : REGTEST_BLOCK_DATA) {
            Block block{hex_string_to_byte_vec(data)};
            BlockHeader header = block.GetHeader();
            BlockValidationState state = chainman->ProcessBlockHeader(header);
            BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);
            BOOST_CHECK(state.GetBlockValidationResult() == BlockValidationResult::UNSET);
            BlockTreeEntry entry{*chainman->GetBlockTreeEntry(header.Hash())};
            BOOST_CHECK(!chainman->GetChain().Contains(entry));
            BlockTreeEntry best_entry{chainman->GetBestEntry()};
            BlockHash hash{entry.GetHash()};
            BOOST_CHECK(hash == best_entry.GetHeader().Hash());
        }
    }

    // Validate 206 regtest blocks in total.
    // Stop halfway to check that it is possible to continue validating starting
    // from prior state.
    const size_t mid{REGTEST_BLOCK_DATA.size() / 2};

    {
        auto chainman{create_chainman(
            test_directory, /*reindex=*/false, /*wipe_chainstate=*/false,
            /*block_tree_db_in_memory=*/false, /*chainstate_db_in_memory=*/false, context)};
        for (size_t i{0}; i < mid; i++) {
            Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
            bool new_block{false};
            BOOST_CHECK(chainman->ProcessBlock(block, &new_block));
            BOOST_CHECK(new_block);
        }
    }

    auto chainman{create_chainman(
        test_directory, /*reindex=*/false, /*wipe_chainstate=*/false,
        /*block_tree_db_in_memory=*/false, /*chainstate_db_in_memory=*/false, context)};

    for (size_t i{mid}; i < REGTEST_BLOCK_DATA.size(); i++) {
        Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[i])};
        bool new_block{false};
        BOOST_CHECK(chainman->ProcessBlock(block, &new_block));
        BOOST_CHECK(new_block);
    }

    auto chain = chainman->GetChain();
    auto tip = chain.Entries().back();
    auto read_block = chainman->ReadBlock(tip).value();
    check_equal(read_block.ToBytes(), hex_string_to_byte_vec(REGTEST_BLOCK_DATA[REGTEST_BLOCK_DATA.size() - 1]));

    auto tip_2 = tip.GetPrevious().value();
    auto read_block_2 = chainman->ReadBlock(tip_2).value();
    check_equal(read_block_2.ToBytes(), hex_string_to_byte_vec(REGTEST_BLOCK_DATA[REGTEST_BLOCK_DATA.size() - 2]));

    Txid txid = read_block.Transactions()[0].Txid();
    Txid txid_2 = read_block_2.Transactions()[0].Txid();
    BOOST_CHECK(txid != txid_2);
    BOOST_CHECK(txid == txid);
    CheckHandle(txid, txid_2);

    auto find_transaction = [&chainman](const TxidView& target_txid) -> std::optional<Transaction> {
        auto chain = chainman->GetChain();
        for (const auto block_tree_entry : chain.Entries()) {
            auto block{chainman->ReadBlock(block_tree_entry)};
            for (const TransactionView transaction : block->Transactions()) {
                if (transaction.Txid() == target_txid) {
                    return Transaction{transaction};
                }
            }
        }
        return std::nullopt;
    };

    for (const auto block_tree_entry : chain.Entries()) {
        auto block{chainman->ReadBlock(block_tree_entry)};
        for (const auto transaction : block->Transactions()) {
            std::vector<TransactionInput> inputs;
            std::vector<TransactionOutput> spent_outputs;
            for (const auto input : transaction.Inputs()) {
                OutPointView point = input.OutPoint();
                if (point.index() == std::numeric_limits<uint32_t>::max()) {
                    continue;
                }
                inputs.emplace_back(input);
                BOOST_CHECK(point.Txid() != transaction.Txid());
                std::optional<Transaction> tx = find_transaction(point.Txid());
                BOOST_CHECK(tx.has_value());
                BOOST_CHECK(point.Txid() == tx->Txid());
                spent_outputs.emplace_back(tx->GetOutput(point.index()));
            }
            BOOST_CHECK(inputs.size() == spent_outputs.size());
            ScriptVerifyStatus status = ScriptVerifyStatus::OK;
            const PrecomputedTransactionData precomputed_txdata{transaction, spent_outputs};
            for (size_t i{0}; i < inputs.size(); ++i) {
                BOOST_CHECK(spent_outputs[i].GetScriptPubkey().Verify(spent_outputs[i].Amount(), transaction, &precomputed_txdata, i, ScriptVerificationFlags::ALL, status));
            }
        }
    }

    // Read spent outputs for current tip and its previous block
    BlockSpentOutputs block_spent_outputs{chainman->ReadBlockSpentOutputs(tip)};
    BlockSpentOutputs block_spent_outputs_prev{chainman->ReadBlockSpentOutputs(*tip.GetPrevious())};
    CheckHandle(block_spent_outputs, block_spent_outputs_prev);
    CheckRange(block_spent_outputs_prev.TxsSpentOutputs(), block_spent_outputs_prev.Count());
    BOOST_CHECK_EQUAL(block_spent_outputs.Count(), 1);

    // Get transaction spent outputs from the last transaction in the two blocks
    TransactionSpentOutputsView transaction_spent_outputs{block_spent_outputs.GetTxSpentOutputs(block_spent_outputs.Count() - 1)};
    TransactionSpentOutputs owned_transaction_spent_outputs{transaction_spent_outputs};
    TransactionSpentOutputs owned_transaction_spent_outputs_prev{block_spent_outputs_prev.GetTxSpentOutputs(block_spent_outputs_prev.Count() - 1)};
    CheckHandle(owned_transaction_spent_outputs, owned_transaction_spent_outputs_prev);
    CheckRange(transaction_spent_outputs.Coins(), transaction_spent_outputs.Count());

    // Get the last coin from the transaction spent outputs
    CoinView coin{transaction_spent_outputs.GetCoin(transaction_spent_outputs.Count() - 1)};
    BOOST_CHECK(!coin.IsCoinbase());
    Coin owned_coin{coin};
    Coin owned_coin_prev{owned_transaction_spent_outputs_prev.GetCoin(owned_transaction_spent_outputs_prev.Count() - 1)};
    CheckHandle(owned_coin, owned_coin_prev);

    // Validate coin properties
    TransactionOutputView output = coin.GetOutput();
    uint32_t coin_height = coin.GetConfirmationHeight();
    BOOST_CHECK_EQUAL(coin_height, 143);
    BOOST_CHECK_EQUAL(output.Amount(), 3949990974);

    // Test script pubkey serialization
    auto script_pubkey = output.GetScriptPubkey();
    auto script_pubkey_bytes{script_pubkey.ToBytes()};
    BOOST_CHECK_EQUAL(script_pubkey_bytes.size(), 34);
    auto round_trip_script_pubkey{ScriptPubkey(script_pubkey_bytes)};
    BOOST_CHECK_EQUAL(round_trip_script_pubkey.ToBytes().size(), 34);

    for (const auto tx_spent_outputs : block_spent_outputs.TxsSpentOutputs()) {
        for (const auto coins : tx_spent_outputs.Coins()) {
            BOOST_CHECK_GT(coins.GetOutput().Amount(), 1);
        }
    }

    CheckRange(chain.Entries(), chain.CountEntries());

    for (const BlockTreeEntry entry : chain.Entries()) {
        std::optional<Block> block{chainman->ReadBlock(entry)};
        if (block) {
            for (const TransactionView transaction : block->Transactions()) {
                for (const TransactionOutputView output : transaction.Outputs()) {
                    // skip data carrier outputs
                    if ((unsigned char)output.GetScriptPubkey().ToBytes()[0] == 0x6a) {
                        continue;
                    }
                    BOOST_CHECK_GT(output.Amount(), 1);
                }
            }
        }
    }

    int32_t count{0};
    for (const auto entry : chain.Entries()) {
        BOOST_CHECK_EQUAL(entry.GetHeight(), count);
        ++count;
    }
    BOOST_CHECK_EQUAL(count, chain.CountEntries());


    fs::remove(test_directory.m_directory / "blocks" / "blk00000.dat");
    BOOST_CHECK(!chainman->ReadBlock(tip_2).has_value());
    fs::remove(test_directory.m_directory / "blocks" / "rev00000.dat");
    BOOST_CHECK_THROW(chainman->ReadBlockSpentOutputs(tip), std::runtime_error);
}

// -----------------------------------------------------------------------------
// CheckTransaction tests
//
// Transaction hex below is copied from src/test/data/tx_invalid.json (entries
// marked "BADTX") and tx_valid.json. CheckTransaction performs only basic context-free
// consensus checks and can only produce two outcomes:
//   - VALID  (ValidationMode::VALID, TxValidationResult::UNSET)
//   - INVALID (ValidationMode::INVALID, TxValidationResult::CONSENSUS)
// Other TxValidationResult values are set by higher-level validation and are
// not reachable through btck_transaction_check.
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(btck_transaction_check_tests)
{
    using namespace btck;

    constexpr std::string_view valid_tx_hex{
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006a473044022067288ea50aa799543a536ff9306f8e1cba05b9c6b10951175b92"
        "4f96732555ed022026d7b5265f38d21541519e4a1e55044d5b9e17e15cdbaf29ae3792e9"
        "9e883e7a012103ba8c8b86dea131c22ab967e6dd99bdae8eff7a1f75a2c35f1f944109e3"
        "fe5e22ffffffff010000000000000000015100000000"};
    constexpr std::string_view no_outputs_tx_hex{
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006d483045022100f16703104aab4e4088317c862daec83440242411b039d14280e0"
        "3dd33b487ab802201318a7be236672c5c56083eb7a5a195bc57a40af7923ff8545016cd3b5"
        "71e2a601232103c40e5d339df3f30bf753e7e04450ae4ef76c9e45587d1d993bdc4cd06f06"
        "51c7acffffffff0000000000"};

    auto expect_valid = [](std::string_view hex) {
        Transaction tx{hex_string_to_byte_vec(hex)};
        TxValidationState st;
        BOOST_CHECK(CheckTransaction(tx, st));
        BOOST_CHECK(st.GetValidationMode() == ValidationMode::VALID);
        BOOST_CHECK(st.GetTxValidationResult() == TxValidationResult::UNSET);
    };

    auto expect_invalid = [](std::string_view hex) {
        Transaction tx{hex_string_to_byte_vec(hex)};
        TxValidationState st;
        BOOST_CHECK(!CheckTransaction(tx, st));
        BOOST_CHECK(st.GetValidationMode() == ValidationMode::INVALID);
        BOOST_CHECK(st.GetTxValidationResult() == TxValidationResult::CONSENSUS);
    };

    // Valid: simple 1-in 1-out transaction (from tx_valid.json)
    expect_valid(valid_tx_hex);

    // Valid coinbase with scriptSig size 2 (from tx_valid.json)
    expect_valid(
        "01000000010000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff025151ffffffff010000000000000000015100000000");

    // No outputs (BADTX from tx_invalid.json)
    expect_invalid(no_outputs_tx_hex);

    {
        Transaction valid_tx{hex_string_to_byte_vec(valid_tx_hex)};
        Transaction invalid_tx{hex_string_to_byte_vec(no_outputs_tx_hex)};
        TxValidationState state;

        BOOST_CHECK(btck_transaction_check(valid_tx.get(), state.get()) == 1);
        BOOST_CHECK(state.GetValidationMode() == ValidationMode::VALID);
        BOOST_CHECK(state.GetTxValidationResult() == TxValidationResult::UNSET);

        BOOST_CHECK(btck_transaction_check(invalid_tx.get(), state.get()) == 0);
        BOOST_CHECK(state.GetValidationMode() == ValidationMode::INVALID);
        BOOST_CHECK(state.GetTxValidationResult() == TxValidationResult::CONSENSUS);
    }

    // Negative output (BADTX)
    expect_invalid(
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006d4830450220063222cbb128731fc09de0d7323746539166544d6c1df84d867cce"
        "a84bcc8903022100bf568e8552844de664cd41648a031554327aa8844af34b4f27397c65b9"
        "2c04de0123210243ec37dee0e2e053a9c976f43147e79bc7d9dc606ea51010af1ac80db6b0"
        "69e1acffffffff01ffffffffffffffff015100000000");

    // MAX_MONEY + 1 output (BADTX)
    expect_invalid(
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006e493046022100e1eadba00d9296c743cb6ecc703fd9ddc9b3cd12906176a226ae"
        "4c18d6b00796022100a71aef7d2874deff681ba6080f1b278bac7bb99c61b08a85f4311970"
        "ffe7f63f012321030c0588dc44d92bdcbf8e72093466766fdc265ead8db64517b0c542275b"
        "70fffbacffffffff010140075af0750700015100000000");

    // MAX_MONEY output + 1 output: sum exceeds MAX_MONEY (BADTX)
    expect_invalid(
        "01000000010001000000000000000000000000000000000000000000000000000000000000"
        "000000006d483045022027deccc14aa6668e78a8c9da3484fbcd4f9dcc9bb7d1b85146314b"
        "21b9ae4d86022100d0b43dece8cfb07348de0ca8bc5b86276fa88f7f2138381128b7c36ab2"
        "e42264012321029bb13463ddd5d2cc05da6e84e37536cb9525703cfd8f43afdb414988987a"
        "92f6acffffffff020040075af075070001510001000000000000015100000000");

    // Duplicate inputs (BADTX)
    expect_invalid(
        "01000000020001000000000000000000000000000000000000000000000000000000000000"
        "000000006c47304402204bb1197053d0d7799bf1b30cd503c44b58d6240cccbdc85b6fe76d"
        "087980208f02204beeed78200178ffc6c74237bb74b3f276bbb4098b5605d814304fe128bf"
        "1431012321039e8815e15952a7c3fada1905f8cf55419837133bd7756c0ef14fc8dfe50c0d"
        "eaacffffffff0001000000000000000000000000000000000000000000000000000000000000"
        "000000006c47304402202306489afef52a6f62e90bf750bbcdf40c06f5c6b138286e6b6b8617"
        "6bb9341802200dba98486ea68380f47ebb19a7df173b99e6bc9c681d6ccf3bde31465d1f16"
        "b3012321039e8815e15952a7c3fada1905f8cf55419837133bd7756c0ef14fc8dfe50c0dea"
        "acffffffff010000000000000000015100000000");

    // Coinbase with scriptSig size 1: too small (BADTX)
    expect_invalid(
        "01000000010000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff0151ffffffff010000000000000000015100000000");

    // Coinbase with scriptSig size 101: too large (BADTX)
    expect_invalid(
        "01000000010000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff6551515151515151515151515151515151515151515151515151515151515151515151"
        "515151515151515151515151515151515151515151515151515151515151515151515151515151"
        "51515151515151515151515151515151515151515151515151515151ffffffff01000000000000"
        "0000015100000000");

    // Null prevout in non-coinbase: two inputs, one is null (BADTX)
    expect_invalid(
        "01000000020000000000000000000000000000000000000000000000000000000000000000"
        "ffffffff00ffffffff000100000000000000000000000000000000000000000000000000000000"
        "00000000000000ffffffff010000000000000000015100000000");
}

class KernelMockTime
{
public:
    explicit KernelMockTime(std::chrono::seconds timestamp) { set(timestamp); }
    ~KernelMockTime()
    {
        set_mock_time(std::chrono::seconds{0});
    }

    KernelMockTime(const KernelMockTime&) = delete;
    KernelMockTime& operator=(const KernelMockTime&) = delete;

    void set(std::chrono::seconds timestamp) { set_mock_time(timestamp); }
};

BOOST_AUTO_TEST_CASE(btck_set_mock_time_tests)
{
    // Out-of-range timestamps throw
    BOOST_CHECK_EXCEPTION(set_mock_time(std::chrono::seconds{-1}), std::runtime_error, HasReason("timestamp out of range"));
    constexpr std::chrono::seconds max_time{std::numeric_limits<uint32_t>::max()};
    BOOST_CHECK_EXCEPTION(set_mock_time(max_time + std::chrono::seconds{1}), std::runtime_error, HasReason("timestamp out of range"));

    // Confirm the mock time actually takes effect by exercising the header future-time check
    auto test_directory{TestDirectory{"set_mock_time_test_bitcoin_kernel"}};
    auto notifications{std::make_shared<TestKernelNotifications>()};
    auto context{create_context(notifications, ChainType::REGTEST)};
    auto chainman{create_chainman(
        test_directory, /*reindex=*/false, /*wipe_chainstate=*/false,
        /*block_tree_db_in_memory=*/true, /*chainstate_db_in_memory=*/true, context)};

    Block block{hex_string_to_byte_vec(REGTEST_BLOCK_DATA[0])};
    BlockHeader header{block.GetHeader()};
    const std::chrono::seconds block_time{header.Timestamp()};

    // With the time set 3h before the header, the kernel must see the header as >2h in the future and reject it
    KernelMockTime mock_time{block_time - std::chrono::hours{3}};
    BlockValidationState future_state{chainman->ProcessBlockHeader(header)};
    BOOST_CHECK(future_state.GetValidationMode() == ValidationMode::INVALID);
    BOOST_CHECK(future_state.GetBlockValidationResult() == BlockValidationResult::TIME_FUTURE);

    // At the upper bound the header is far in the past and must be accepted; this also
    // confirms the future-time check's "now + 2h" computation doesn't overflow when now is at its max.
    mock_time.set(max_time);
    BlockValidationState ok_state{chainman->ProcessBlockHeader(header)};
    BOOST_CHECK(ok_state.GetValidationMode() == ValidationMode::VALID);
    BOOST_CHECK(ok_state.GetBlockValidationResult() == BlockValidationResult::UNSET);
}
