# WAX / Antelope Contract Security Anti-Patterns (Vulnerable vs Fixed)

> **WARNING:** `contracts/vulnerable/wax_sec_antipatterns_vulnerable.cpp` is **intentionally vulnerable** and exists solely for side-by-side security education. **NEVER deploy it to mainnet or testnet.** It is isolated in its own directory, suffixed `_vulnerable`, and built under a separate CI target (`compile-vulnerable-do-not-deploy`).

An educational WAX / Antelope C++17 security lab pairing 5 classic, publicly documented smart-contract anti-patterns with their fixed implementations and executable side-by-side tests.

- **Status**: Educational example — **not deployed on WAX mainnet and not audited**.

At 5000 bps, amount `1844674407370955` still matches the wide fee. The next unit makes the 64-bit fee `-922337203685477`. A note of length `256` costs `384`. Length `257` is refused. [ONE-PAST-WRAP.md](ONE-PAST-WRAP.md).

## The 5 Anti-Patterns Covered

| # | Anti-Pattern | Vulnerable Code | Fixed Code |
| --- | --- | --- | --- |
| 1 | **Fake-token `on_notify` spoofing** | Checks `quantity.symbol` only, ignoring `get_first_receiver()` | Enforces `get_first_receiver() == "eosio.token"_n` |
| 2 | **64-bit integer overflow** | `(amount * bps) / 10000` in `int64_t` wraps on large 8-decimal values | Widens to `__uint128_t` before multiplying |
| 3 | **`has_auth()` misuse** | Calls `has_auth(owner)` without checking its boolean return | Enforces `require_auth(owner)` |
| 4 | **RAM-payer griefing** | `emplace(get_self(), ...)` on unbounded user notes | User pays RAM (`emplace(author, ...)`), 256-byte cap, `deletenote()` cleanup |
| 5 | **Predictable block-time RNG** | Uses `current_time_point().sec_since_epoch() % 2` | Uses `orng.wax` VRF `requestrand` + `require_auth("orng.wax"_n)` callback |

## Running Tests & Compilation

```bash
npm test
```

CI compiles both targets deterministically with `waxteam/cdt:v5.0.3wax02-v4.1.0` (with the vulnerable target clearly fenced as `compile-vulnerable-do-not-deploy`).

## Common Misconceptions

- **"Checking `quantity.symbol == symbol(\"WAX\", 8)` proves the tokens are real WAX."** False. Anyone can deploy an `eosio.token` clone with symbol `8,WAX`. Only `get_first_receiver() == "eosio.token"_n` proves the notification came from the canonical WAX token contract.
- **"`has_auth(acc)` and `require_auth(acc)` do the same thing."** False. `has_auth` only *returns* `bool` (used for branching); `require_auth` *aborts* the transaction if authority is missing.
- **"Block timestamps or transaction IDs are unpredictable enough for small drops."** False. For any value-bearing drop on WAX, use `orng.wax` VRF.

## Read More

- [WAX Developer Docs — Smart Contract Security](https://docs.wax.io/build/dapp-development/smart-contract-quickstart/)
- [WAX RNG (`orng.wax`) Tutorial](https://docs.wax.io/build/tutorials/create-wax-rng-smart-contract/rng_sample)
- [Antelope Developer Docs](https://docs.antelope.io/)

MIT — Pixel Journey
