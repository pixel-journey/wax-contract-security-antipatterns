import test from "node:test";
import assert from "node:assert/strict";
import { calcFeeFixed128, calcFeeVulnerable64, postNoteFixed } from "../src/patterns.mjs";

test("one unit past the last safe amount flips the 64-bit fee negative", () => {
  const bps = 5000n;
  const last = 1844674407370955n;
  const next = 1844674407370956n;
  assert.equal(calcFeeVulnerable64(last, bps), calcFeeFixed128(last, bps));
  assert.equal(calcFeeVulnerable64(last, bps), 922337203685477n);
  assert.equal(calcFeeVulnerable64(next, bps), -922337203685477n);
  assert.equal(calcFeeFixed128(next, bps), 922337203685478n);
});

test("a 256-byte note is allowed and costs 384, and 257 is refused", () => {
  const state = { ramUsedByUsers: new Map(), notes: [] };
  postNoteFixed(state, { author: "alice", text: "x".repeat(256) });
  assert.equal(state.ramUsedByUsers.get("alice"), 384);
  assert.throws(() => postNoteFixed({ ramUsedByUsers: new Map(), notes: [] }, { author: "alice", text: "x".repeat(257) }), /1\.\.256/);
});
