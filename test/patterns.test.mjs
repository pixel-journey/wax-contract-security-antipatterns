import test from "node:test";
import assert from "node:assert/strict";
import {
  creditVulnerable,
  creditFixed,
  calcFeeVulnerable64,
  calcFeeFixed128,
  resetVulnerable,
  resetFixed,
  postNoteVulnerable,
  postNoteFixed,
} from "../src/patterns.mjs";

test("#1 fake-token spoofing succeeds on vulnerable handler and is blocked on fixed handler", () => {
  const sVuln = { balances: new Map() };
  const fakeTx = { firstReceiver: "evil.token", from: "attacker", symbol: "8,WAX", amount: 1_000_00000000n };
  creditVulnerable(sVuln, fakeTx);
  assert.equal(sVuln.balances.get("attacker"), 1_000_00000000n);

  const sFixed = { balances: new Map() };
  assert.throws(() => creditFixed(sFixed, fakeTx), /unexpected token contract/);
  assert.equal(sFixed.balances.get("attacker"), undefined);
});

test("#2 64-bit multiplication overflows while 128-bit fee math stays exact", () => {
  const amount = 2_000_000_000_000_000n; // 20M tokens at 8 decimals
  const bps = 5000n; // 50%
  const vulnFee = calcFeeVulnerable64(amount, bps);
  const fixedFee = calcFeeFixed128(amount, bps);
  assert.equal(fixedFee, 1_000_000_000_000_000n);
  assert.notEqual(vulnFee, fixedFee, "64-bit multiply wraps around");
});

test("#3 missing require_auth lets attacker wipe victim balance; fixed blocks it", () => {
  const sVuln = { balances: new Map([["alice", 500n]]) };
  resetVulnerable(sVuln, { caller: "eve", owner: "alice" });
  assert.equal(sVuln.balances.has("alice"), false);

  const sFixed = { balances: new Map([["alice", 500n]]) };
  assert.throws(() => resetFixed(sFixed, { caller: "eve", owner: "alice" }), /missing authority/);
  assert.equal(sFixed.balances.get("alice"), 500n);
});

test("#4 contract-paid RAM griefing drains contract RAM; fixed bills author and bounds size", () => {
  const sVuln = { ramUsedByContract: 0, notes: [] };
  postNoteVulnerable(sVuln, { author: "spammer", text: "x".repeat(4096) });
  assert.ok(sVuln.ramUsedByContract > 4000);

  const sFixed = { ramUsedByContract: 0, ramUsedByUsers: new Map(), notes: [] };
  assert.throws(() => postNoteFixed(sFixed, { author: "spammer", text: "x".repeat(4096) }), /1..256 bytes/);
  postNoteFixed(sFixed, { author: "alice", text: "hello" });
  assert.equal(sFixed.ramUsedByContract, 0);
  assert.ok(sFixed.ramUsedByUsers.get("alice") > 0);
});
