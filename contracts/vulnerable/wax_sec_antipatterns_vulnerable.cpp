#include <eosio/asset.hpp>
#include <eosio/eosio.hpp>
#include <eosio/system.hpp>
#include <string>

using namespace eosio;

/**
 * ============================================================================
 * WARNING: INTENTIONALLY VULNERABLE EDUCATIONAL CONTRACT — DO NOT DEPLOY!
 * ============================================================================
 * This file demonstrates 5 generic, publicly documented Antelope / WAX
 * smart-contract anti-patterns. It is compiled under a separate CI target
 * solely so students can inspect real CDT-valid code alongside the fixed
 * implementation in contracts/fixed/wax_sec_antipatterns_fixed.cpp.
 *
 * Anti-patterns shown:
 *   1. Fake-token spoofing: missing get_first_receiver() check on *::transfer
 *   2. int64_t overflow: multiplying raw asset.amount * bps in 64-bit arithmetic
 *   3. Broken auth: calling has_auth() without enforcing require_auth()
 *   4. RAM-payer griefing: contract pays RAM for unbounded user-created rows
 *   5. Predictable RNG: deriving a payout outcome from block timestamp
 */
CONTRACT wax_sec_antipatterns_vulnerable : public contract {
public:
    using contract::contract;

    struct [[eosio::table]] bal_row {
        name owner;
        int64_t amount = 0;

        uint64_t primary_key() const { return owner.value; }
    };

    struct [[eosio::table]] note_row {
        uint64_t id = 0;
        name author;
        std::string text;

        uint64_t primary_key() const { return id; }
    };

    using balances_table = multi_index<"balances"_n, bal_row>;
    using notes_table = multi_index<"notes"_n, note_row>;

    // [VULNERABLE #1] Missing get_first_receiver() check!
    // Any attacker can deploy their own token contract with symbol "WAX" and trigger this handler.
    [[eosio::on_notify("*::transfer")]]
    void on_transfer_vuln(const name& from, const name& to, const asset& quantity, const std::string& memo) {
        if (from == get_self() || to != get_self()) return;
        check(quantity.symbol == symbol("WAX", 8), "must be WAX");
        check(quantity.amount > 0, "positive only");

        balances_table bals(get_self(), get_self().value);
        auto it = bals.find(from.value);
        if (it == bals.end()) {
            bals.emplace(get_self(), [&](auto& r) {
                r.owner = from;
                r.amount = quantity.amount;
            });
        } else {
            bals.modify(it, same_payer, [&](auto& r) {
                r.amount += quantity.amount;
            });
        }
    }

    // [VULNERABLE #2] 64-bit integer overflow on fee calculation!
    // For large 8-decimal amounts, amount * bps overflows int64_t before dividing by 10000.
    [[eosio::action]]
    void calcfeevuln(int64_t amount, int64_t bps) {
        check(amount > 0 && bps >= 0 && bps <= 10000, "bad inputs");
        const int64_t fee = (amount * bps) / 10000; // BUG: overflows when amount > INT64_MAX / bps
        check(fee >= 0, "negative fee");
    }

    // [VULNERABLE #3] has_auth() result ignored — anyone can reset another user's balance!
    [[eosio::action]]
    void resetvuln(const name& owner) {
        (void)has_auth(owner); // BUG: has_auth returns bool; it does NOT abort!
        balances_table bals(get_self(), get_self().value);
        auto it = bals.find(owner.value);
        if (it != bals.end()) {
            bals.erase(it);
        }
    }

    // [VULNERABLE #4] RAM-payer griefing: contract pays RAM for unbounded rows with no auth/limit.
    [[eosio::action]]
    void postnotevuln(const name& author, const std::string& text) {
        require_auth(author);
        notes_table notes(get_self(), get_self().value);
        notes.emplace(get_self(), [&](auto& n) { // BUG: get_self() pays RAM for attacker's spam
            n.id = notes.available_primary_key();
            n.author = author;
            n.text = text;
        });
    }

    // [VULNERABLE #5] Predictable block-timestamp RNG!
    // Callers and block producers know current_time_point() before executing the action.
    [[eosio::action]]
    void flipvuln(const name& player) {
        require_auth(player);
        const uint32_t ts = current_time_point().sec_since_epoch();
        const bool won = (ts % 2U) == 0U; // BUG: trivially predictable/grindable
        check(won || !won, "unreachable");
    }
};
