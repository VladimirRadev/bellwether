#!/usr/bin/env node
// How many real accounts can one stolen key empty? Takes the latest accounts that sent a payment on
// Stellar mainnet and counts those where a single key alone reaches the threshold for a payment.
//   node tools/one-key-share.mjs [accounts=1000]      read-only, public Horizon API
const API = 'https://horizon.stellar.org';
const want = Number(process.argv[2] ?? 1000);
const get = async (url) => {
  for (;;) {
    const r = await fetch(url);
    if (r.ok) return r.json();
    if (r.status === 404) return null; // closed since then
    if (r.status !== 429 && r.status < 500) throw new Error(`${r.status} ${url}`);
    await new Promise((ok) => setTimeout(ok, 5000));
  }
};

const seen = new Set();
let first, last;
for (let url = `${API}/payments?order=desc&limit=200`; seen.size < want;) {
  const page = await get(url);
  for (const p of page._embedded.records) {
    first ??= p.created_at;
    last = p.created_at;
    if (seen.size < want && p.type === 'payment' && p.from.startsWith('G')) seen.add(p.from);
  }
  url = page._links.next.href;
}

let oneKey = 0;
let total = 0;
const queue = [...seen];
await Promise.all(Array.from({ length: 8 }, async () => {
  while (queue.length) {
    const a = await get(`${API}/accounts/${queue.pop()}`);
    if (!a) continue;
    total++;
    // A threshold of 0 still needs one valid signature of any weight above 0.
    const need = Math.max(1, a.thresholds.med_threshold);
    if (a.signers.some((s) => s.type === 'ed25519_public_key' && s.weight >= need)) oneKey++;
  }
}));
console.log(`${oneKey} of ${total} accounts that sent a payment on mainnet between ${last} and ${first} can be emptied with one key (${((100 * oneKey) / total).toFixed(1)} %); ${seen.size - total} more were closed since`);
