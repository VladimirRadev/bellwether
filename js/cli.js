#!/usr/bin/env node
// `npm run demo`: the whole Bellwether story on Stellar testnet, with friendbot funds only.
// Prints every step with a stellar.expert link and writes evidence/testnet-<time>.json.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import {
  Client, Keypair, Refused, TESTNET, addr, bytes, friendbot, hotSigner, i128, pqKeygen, pqSigner, xlmContract,
} from './bellwether.js';

const WASM = new URL('../target/wasm32v1-none/release/bellwether_account.wasm', import.meta.url);
const XLM = 10_000_000n; // stroops per XLM
const tx = (h) => `${TESTNET.explorer}/tx/${h}`;
const log = (...a) => console.log(...a);

async function demo() {
  const wasm = await readFile(WASM).catch(() => {
    throw new Error('wasm missing: run `npm run build:contract` first');
  });
  const evidence = { network: 'testnet', startedAt: new Date().toISOString(), steps: [] };
  const record = (step, r, extra = {}) => {
    evidence.steps.push({ step, ...r, ...extra, link: r.hash && tx(r.hash) });
    log(`  ok  ${step}${r.hash ? `\n      ${tx(r.hash)}` : ''}${r.cpuInstructions ? `\n      cpu ${r.cpuInstructions.toLocaleString()} instr, fee ${r.feeCharged} stroops, ${r.txBytes} B` : ''}`);
  };
  const refused = async (step, p) => {
    try {
      await p;
      throw new Error(`${step}: expected a refusal`);
    } catch (e) {
      if (!(e instanceof Refused)) throw e;
      evidence.steps.push({ step, refused: e.code });
      log(`  no  ${step}  -> ${e.code} (as designed)`);
      if (process.env.DEBUG) log(e.detail);
    }
  };

  log('1. fee payer and merchant from friendbot');
  const payer = Keypair.random();
  const merchant = Keypair.random();
  await Promise.all([friendbot(payer.publicKey()), friendbot(merchant.publicKey())]);
  const c = new Client({ source: payer });
  const xlm = xlmContract(TESTNET.passphrase);

  log('2. keys: ML-DSA-65 owner key (1952 B public) + Ed25519 hot key');
  const owner = pqKeygen();
  const hot = Keypair.random();

  log('3. deploy the account');
  const { contractId: account, upload, create } = await c.deploy(wasm, owner.publicKey, hot.rawPublicKey());
  record('upload wasm', upload);
  record('create account (constructor stores both keys)', create);
  evidence.account = account;
  evidence.accountLink = `${TESTNET.explorer}/contract/${account}`;
  log(`      account ${evidence.accountLink}`);

  log('4. fund the account with 100 XLM (classic G-account auth, baseline)');
  record('fund 100 XLM', await c.call(xlm, 'transfer', [addr(payer.publicKey()), addr(account), i128(100n * XLM)]));

  const pq = pqSigner(owner.secretKey);
  log('5. owner (post-quantum signature) sets a 5 XLM/day hot-key limit');
  record('set_daily_limit 5 XLM (ML-DSA)', await c.call(account, 'set_daily_limit', [addr(xlm), i128(5n * XLM)], pq));

  const pay = (amount) => [addr(account), addr(merchant.publicKey()), i128(amount)];
  log('6. owner pays 10 XLM to the merchant with an ML-DSA-65 signature');
  record('transfer 10 XLM (ML-DSA)', await c.call(xlm, 'transfer', pay(10n * XLM), pq));

  const hk = hotSigner(hot);
  log('7. hot key pays 3 XLM: inside the 5 XLM/day limit');
  record('transfer 3 XLM (hot key)', await c.call(xlm, 'transfer', pay(3n * XLM), hk));
  log('8. hot key tries 3 XLM more, then administration: both refused by __check_auth');
  await refused('transfer 3 XLM more (hot key, 6 > 5)', c.call(xlm, 'transfer', pay(3n * XLM), hk));
  await refused('set_daily_limit via hot key', c.call(account, 'set_daily_limit', [addr(xlm), i128(1000n * XLM)], hk));
  await refused('set_hot_key via hot key', c.call(account, 'set_hot_key', [bytes(Keypair.random().rawPublicKey())], hk));
  evidence.spentToday = String(await c.view(account, 'spent_today', addr(xlm)));

  log('9. owner rotates to a fresh ML-DSA-65 key; the old key stops working');
  const next = pqKeygen();
  record('rotate_pq_key (old ML-DSA key)', await c.call(account, 'rotate_pq_key', [bytes(next.publicKey)], pq));
  await refused('transfer with the retired key', c.call(xlm, 'transfer', pay(1n * XLM), pq));
  record('transfer 1 XLM (new ML-DSA key)', await c.call(xlm, 'transfer', pay(1n * XLM), pqSigner(next.secretKey)));

  evidence.finishedAt = new Date().toISOString();
  await mkdir(new URL('../evidence/', import.meta.url), { recursive: true });
  const out = new URL('../evidence/testnet-run.json', import.meta.url);
  await writeFile(out, JSON.stringify(evidence, (_, v) => (typeof v === 'bigint' ? String(v) : v), 2));
  log(`\nevidence written to ${out.pathname.split('/').slice(-2).join('/')}`);
}

const [cmd] = process.argv.slice(2);
if (cmd === 'demo') demo().catch((e) => { console.error(e); process.exit(1); });
else console.log('usage: node js/cli.js demo');
