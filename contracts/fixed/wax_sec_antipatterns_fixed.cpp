#include <eosio/action.hpp>
#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/system.hpp>
#include <string>
#include <tuple>

using namespace eosio;

/**
 * Educational FIXED counterpart to wax_sec_antipatterns_vulnerable.cpp.
 *
 * Fixes all 5 generic Antelope / WAX anti-patterns:
 *   1. Strict get_first_receiver() == "eosio.token"_n check
 *   2. __uint128_t intermediate arithmetic for fee calculation
 *   3. Proper require_auth(owner) authorization enforcement
 *   4. User-paid RAM (emplace(author, ...)) + length cap + delete cleanup
 *   5. Verifiable randomness via orng.wax VRF callback (require_auth("orng.wax"_n))
 *
 * Educational example — not deployed on mainnet and not audited.
 */
CONTRACT wax_sec_antipatterns_fixed : public contract {
public:
    using contract::contract;

    static constexpr name EXPECTED_TOKEN = "eosio.token"_n;
    static constexpr name ORNG_CONTRACT = "orng.wax"_n;
    static constexpr size_t MAX_NOTE_BYTES = 256;

    struct [[eosio::table]] bal_row {
        name owner;
        uint64_t amount = 0;

        uint64_t primary_key() const { return owner.value; }
    };

    struct [[eosio::table]] note_row {
        uint64_t id = 0;
        name author;
        std::string text;

        uint64_t primary_key() const { return id; }
    };

    struct [[eosio::table]] rng_job {
        uint64_t assoc_id = 0;
        name player;
        bool resolved = false;
        bool won = false;

        uint64_t primary_key() const { return assoc_id; }
    };

    using balances_table = multi_index<"balances"_n, bal_row>;
    using notes_table = multi_index<"notes"_n, note_row>;
    using jobs_table = multi_index<"rngjobs"_n, rng_job>;

    // [FIXED #1] Verifies get_first_receiver() == EXPECTED_TOKEN before crediting.
    [[eosio::on_notify("*::transfer")]]
    void on_transfer_fixed(const name& from, const name& to, const asset& quantity, const std::string& memo) {
        if (from == get_self() || to != get_self()) return;
        check(get_first_receiver() == EXPECTED_TOKEN, "unexpected token contract");
        check(quantity.symbol == symbol("WAX", 8), "must be WAX");
        check(quantity.amount > 0, "positive only");

        const uint64_t amt = static_cast<uint64_t>(quantity.amount);
        balances_table bals(get_self(), get_self().value);
        auto it = bals.find(from.value);
        if (it == bals.end()) {
            bals.emplace(get_self(), [&](auto& r) {
                r.owner = from;
                r.amount = amt;
            });
        } else {
            check(it->amount <= static_cast<uint64_t>(asset::max_amount) - amt, "balance overflow");
            bals.modify(it, same_payer, [&](auto& r) {
                r.amount += amt;
            });
        }
    }

    // [FIXED #2] Widens to __uint128_t before multiplying so 8-decimal amounts never overflow.
    [[eosio::action]]
    uint64_t calcfeefixed(uint64_t amount, uint64_t bps) {
        check(amount <= static_cast<uint64_t>(asset::max_amount), "amount exceeds max");
        check(bps <= 10000ULL, "bps exceeds 10000");
        const __uint128_t fee_128 = (static_cast<__uint128_t>(amount) * bps) / 10000ULL;
        return static_cast<uint64_t>(fee_128);
    }

    // [FIXED #3] Uses require_auth(owner) so unauthorized callers abort immediately.
    [[eosio::action]]
    void resetfixed(const name& owner) {
        require_auth(owner);
        balances_table bals(get_self(), get_self().value);
        auto it = bals.find(owner.value);
        check(it != bals.end(), "balance not found");
        bals.erase(it);
    }

    // [FIXED #4] Author pays their own RAM, text size is bounded, and deletenote() reclaims RAM.
    [[eosio::action]]
    void postnotefix(const name& author, const std::string& text) {
        require_auth(author);
        check(!text.empty() && text.size() <= MAX_NOTE_BYTES, "note must be 1..256 bytes");
        notes_table notes(get_self(), get_self().value);
        notes.emplace(author, [&](auto& n) {
            n.id = notes.available_primary_key();
            n.author = author;
            n.text = text;
        });
    }

    [[eosio::action]]
    void deletenote(uint64_t id) {
        notes_table notes(get_self(), get_self().value);
        auto it = notes.find(id);
        check(it != notes.end(), "note not found");
        require_auth(it->author);
        notes.erase(it);
    }

    // [FIXED #5] Requests VRF randomness from orng.wax and resolves only in authenticated callback.
    [[eosio::action]]
    void requestflip(uint64_t assoc_id, const name& player, uint64_t signing_value) {
        require_auth(player);
        check(signing_value > 0, "signing_value must be non-zero");

        jobs_table jobs(get_self(), get_self().value);
        check(jobs.find(assoc_id) == jobs.end(), "assoc_id already exists");
        jobs.emplace(player, [&](auto& j) {
            j.assoc_id = assoc_id;
            j.player = player;
            j.resolved = false;
            j.won = false;
        });

        action(
            permission_level{get_self(), "active"_n},
            ORNG_CONTRACT,
            "requestrand"_n,
            std::make_tuple(assoc_id, signing_value, get_self())
        ).send();
    }

    [[eosio::action]]
    void receiverand(uint64_t assoc_id, const checksum256& random_value) {
        require_auth(ORNG_CONTRACT);
        jobs_table jobs(get_self(), get_self().value);
        auto it = jobs.find(assoc_id);
        check(it != jobs.end(), "unknown assoc_id");
        check(!it->resolved, "already resolved");

        const auto bytes = random_value.extract_as_byte_array();
        jobs.modify(it, same_payer, [&](auto& j) {
            j.resolved = true;
            j.won = (bytes[0] & 1U) == 0U;
        });
    }
};
