#!/usr/bin/env node
// Makes ready accounts for the page to use when the test network refuses new ones.
//   node tools/prepare-accounts.mjs <how many> <days to keep them alive> <file for the owner keys>
// web/prepared.json gets the account addresses, the everyday private keys and the key of a funded fee
// payer for each. All of these are meant to be public. The owner keys go only to the file you name; keep it outside the repository.
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { Operation, SorobanDataBuilder, TransactionBuilder, BASE_FEE, rpc, xdr } from '@stellar/stellar-sdk';
import { Client, Keypair, TESTNET, addr, friendbot, i128, pqKeygen, pqSigner, xlmContract } from '../js/account.js';
import { LIMIT, START, XLM, take } from '../js/story.js';

const [count, days, ownerFile] = process.argv.slice(2);
if (!ownerFile) throw new Error('usage: prepare-accounts.mjs <how many> <days> <file for the owner keys>');
const LEDGERS = Number(days) * 17_280;
const out = new URL('../web/prepared.json', import.meta.url);
const wasm = await readFile(new URL('../contracts/account/bellwether_account.wasm', import.meta.url));
const xlm = xlmContract(TESTNET.passphrase);
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** The four ledger entries one payment needs besides the contract code. */
function entriesOf(account) {
  const data = (contract, key) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract: addr(contract).address, key, durability: xdr.ContractDataDurability.persistent,
  }));
  const vec = (name, a) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), addr(a)]);
  return [
    data(account, xdr.ScVal.scvLedgerKeyContractInstance()),
    data(account, vec('Limit', xlm)),
    data(account, vec('Spent', xlm)),
    data(xlm, vec('Balance', account)),
  ];
}

async function keepAlive(client, account) {
  const { server, source } = client;
  // In two steps: rent for the whole time can be more than one transaction may pay (429 XLM).
  for (const [key, extendTo] of entriesOf(account).flatMap((k) => [[k, Math.ceil(LEDGERS / 2)], [k, LEDGERS]])) {
    const tx = new TransactionBuilder(await server.getAccount(source.publicKey()), { fee: BASE_FEE, networkPassphrase: TESTNET.passphrase })
      .addOperation(Operation.extendFootprintTtl({ extendTo }))
      .setSorobanData(new SorobanDataBuilder().setReadOnly([key]).build()).setTimeout(60).build();
    const sim = await server.simulateTransaction(tx);
    if (sim.error) throw new Error(sim.error);
    const ready = rpc.assembleTransaction(tx, sim).build();
    ready.sign(source);
    const sent = await server.sendTransaction(ready);
    const done = await server.pollTransaction(sent.hash, { attempts: 30 });
    if (done.status !== 'SUCCESS') throw new Error(`extend ${sent.hash} ended ${done.status}`);
  }
}

async function prepare() {
  const [payer, thief, everyday] = [Keypair.random(), Keypair.random(), Keypair.random()];
  const owner = pqKeygen();
  await Promise.all([friendbot(payer.publicKey()), friendbot(thief.publicKey())]);
  const c = new Client({ source: payer });
  const { contractId: account } = await c.deploy(wasm, owner.publicKey, everyday.rawPublicKey());
  await appendFile(ownerFile, `${JSON.stringify({ account, ownerSeed: hex(owner.seed) })}\n`, { mode: 0o600 });
  await c.call(xlm, 'transfer', [addr(payer.publicKey()), addr(account), i128(START * XLM + 1n)]);
  await c.call(account, 'set_daily_limit', [addr(xlm), i128(LIMIT * XLM)], pqSigner(owner.secretKey));
  // One stroop creates today's spending record, so that its lifetime can be extended as well.
  const s = { account, xlm, everyday, thief: thief.publicKey(), thiefClient: new Client({ source: thief }) };
  const { refused } = await take(s, 1n);
  if (refused) throw new Error(`first payment refused: ${refused}`);
  await keepAlive(c, account);
  return { account, key: everyday.secret(), payer: thief.secret() };
}

const list = JSON.parse(await readFile(out, 'utf8').catch(() => '[]'));
while (list.length < Number(count)) {
  const made = await Promise.allSettled(Array.from({ length: Math.min(4, Number(count) - list.length) }, prepare));
  for (const m of made) m.status === 'fulfilled' ? list.push(m.value) : console.error(m.reason.message);
  await writeFile(out, `${JSON.stringify(list, null, 2)}\n`);
  console.log(`${list.length} of ${count}`);
}
