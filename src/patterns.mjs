const INT64_MAX = (1n << 63n) - 1n;
const INT64_WRAP = 1n << 64n;

export function creditVulnerable(state, { firstReceiver, from, symbol, amount }) {
  if (symbol !== "8,WAX" || amount <= 0n) throw new Error("bad transfer");
  // BUG: ignores firstReceiver
  state.balances.set(from, (state.balances.get(from) ?? 0n) + amount);
}

export function creditFixed(state, { firstReceiver, from, symbol, amount }) {
  if (firstReceiver !== "eosio.token") throw new Error("unexpected token contract");
  if (symbol !== "8,WAX" || amount <= 0n) throw new Error("bad transfer");
  state.balances.set(from, (state.balances.get(from) ?? 0n) + amount);
}

export function calcFeeVulnerable64(amount, bps) {
  // Simulates signed 64-bit wraparound
  const raw = (amount * bps) % INT64_WRAP;
  const signed = raw > INT64_MAX ? raw - INT64_WRAP : raw;
  return signed / 10000n;
}

export function calcFeeFixed128(amount, bps) {
  if (amount < 0n || bps < 0n || bps > 10000n) throw new Error("bad input");
  return (amount * bps) / 10000n;
}

export function resetVulnerable(state, { caller, owner }) {
  // BUG: ignores caller !== owner
  void caller;
  state.balances.delete(owner);
}

export function resetFixed(state, { caller, owner }) {
  if (caller !== owner) throw new Error("missing authority");
  state.balances.delete(owner);
}

export function postNoteVulnerable(state, { author, text }) {
  state.ramUsedByContract += 128 + text.length;
  state.notes.push({ author, text, payer: "contract" });
}

export function postNoteFixed(state, { author, text }) {
  if (!text.length || text.length > 256) throw new Error("note must be 1..256 bytes");
  state.ramUsedByUsers.set(author, (state.ramUsedByUsers.get(author) ?? 0) + 128 + text.length);
  state.notes.push({ author, text, payer: author });
}
