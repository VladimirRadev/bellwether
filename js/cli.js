#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { Client, Keypair, TESTNET, friendbot, xlmContract } from './account.js';
import { LIMIT, runStory, stroops, take } from './story.js';

const HELP = `stolen-key demo                              the whole story on testnet, writes evidence/testnet-run.json
stolen-key steal <private key> <account> <XLM>  try to take money from an account whose everyday key you have`;

async function demo() {
  const evidence = await runStory(await readFile(new URL('../contracts/account/bellwether_account.wasm', import.meta.url)));
  const out = new URL('../evidence/', import.meta.url);
  await mkdir(out, { recursive: true });
  await writeFile(new URL('testnet-run.json', out), `${JSON.stringify(evidence, null, 2)}\n`);
  console.log('\nevidence written to evidence/testnet-run.json');
}

async function steal(secret, account, amount) {
  if (!secret || !account || !/^\d+(\.\d{1,7})?$/.test(amount ?? '')) throw new Error(HELP);
  const thief = Keypair.random();
  await friendbot(thief.publicKey());
  const s = {
    account, everyday: Keypair.fromSecret(secret), thief: thief.publicKey(),
    xlm: xlmContract(TESTNET.passphrase), thiefClient: new Client({ source: thief }),
  };
  const r = await take(s, stroops(amount)).catch((e) => {
    throw e.code === 'BalanceTooLow' ? new Error(`The account holds less than ${amount} XLM. Try a smaller amount.`) : e;
  });
  console.log(r.refused ? `REFUSED by the network: ${r.refused}` : `You took ${amount} XLM.`);
  console.log(`${TESTNET.explorer}/tx/${r.hash}`);
  if (r.refused === 'DailyLimitExceeded') console.log(`This key may take ${LIMIT} XLM a day in total.`);
}

const [cmd, ...args] = process.argv.slice(2);
const run = { demo, steal }[cmd];
if (run) {
  run(...args).catch((e) => {
    console.error(e.message.includes('maximum uint32')
      ? 'The test network is over its storage target: today a new account costs more than one transaction may pay.\nTry "steal" with a key from web/prepared.json, or read the recorded run in evidence/testnet-run.json.'
      : e.message);
    process.exit(1);
  });
} else console.log(HELP);
