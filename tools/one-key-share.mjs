#!/usr/bin/env node
// From how many real accounts can one key alone send money? Read-only, public Horizon API of Stellar mainnet.
//   node tools/one-key-share.mjs [accounts=1000] [last ledger=now] [file for the raw data]
//
// Sample: the newest accounts that are the sender of a `payment` operation up to the given ledger, each counted once.
// Contract accounts (C…) and path payments are left out. Accounts closed before we look are counted separately.
// Rule: a payment needs signatures whose weights add up to the account's medium threshold, and at least one signature
// when that threshold is 0. "One key" = a single private key (an Ed25519 signer) with a weight above 0 reaches that alone.
// This says nothing about the reserve: one key can send everything except the locked minimum balance.
import { writeFile } from 'node:fs/promises';

const API = 'https://horizon.stellar.org';
const [want = '1000', lastLedger, file] = process.argv.slice(2);
const get = async (url) => {
  for (;;) {
    const r = await fetch(url);
    if (r.ok) return r.json();
    if (r.status === 404) return null; // closed since then
    if (r.status !== 429 && r.status < 500) throw new Error(`${r.status} ${url}`);
    await new Promise((ok) => setTimeout(ok, 5000));
  }
};
const oneKeyCanPay = (a) => a.signers.some((s) => s.type === 'ed25519_public_key' && s.weight >= Math.max(1, a.thresholds.med_threshold));

const seen = new Set();
let first, last;
const cursor = lastLedger ? `&cursor=${(BigInt(lastLedger) + 1n) << 32n}` : '';
for (let url = `${API}/payments?order=desc&limit=200${cursor}`; seen.size < want;) {
  const page = await get(url);
  for (const p of page._embedded.records) {
    if (seen.size >= want) break;
    first ??= p.created_at;
    last = p.created_at;
    if (p.type === 'payment' && p.from.startsWith('G')) seen.add(p.from);
  }
  url = page._links.next.href;
}

const open = [];
const closed = [];
const queue = [...seen];
await Promise.all(Array.from({ length: 8 }, async () => {
  while (queue.length) {
    const id = queue.shift();
    const a = await get(`${API}/accounts/${id}`);
    if (!a) closed.push(id);
    else open.push({ id, thresholds: a.thresholds, signers: a.signers.map(({ key, type, weight }) => ({ key, type, weight })), oneKey: oneKeyCanPay(a) });
  }
}));
const oneKey = open.filter((a) => a.oneKey).length;
console.log(`${seen.size} accounts sent a payment between ${last} and ${first}; ${closed.length} of them were closed since.`);
console.log(`From ${oneKey} of the ${open.length} open ones, one key alone can send money (${((100 * oneKey) / open.length).toFixed(1)} %).`);
if (file) await writeFile(file, `${JSON.stringify({ checkedAt: new Date().toISOString(), firstPayment: last, lastPayment: first, open, closed }, null, 1)}\n`);
