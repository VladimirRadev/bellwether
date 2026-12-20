#!/usr/bin/env node
// `npm run demo`: runs js/demo.js on testnet and writes evidence/testnet-run.json.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { runDemo } from './demo.js';

const WASM = new URL('../target/wasm32v1-none/release/bellwether_account.wasm', import.meta.url);

async function demo() {
  const wasm = await readFile(WASM).catch(() => {
    throw new Error('wasm missing: run `npm run build:contract` first');
  });
  const evidence = await runDemo(wasm);
  await mkdir(new URL('../evidence/', import.meta.url), { recursive: true });
  const out = new URL('../evidence/testnet-run.json', import.meta.url);
  await writeFile(out, JSON.stringify(evidence, (_, v) => (typeof v === 'bigint' ? String(v) : v), 2));
  console.log('\nevidence written to evidence/testnet-run.json');
}

const [cmd] = process.argv.slice(2);
if (cmd === 'demo') demo().catch((e) => { console.error(e); process.exit(1); });
else console.log('usage: node js/cli.js demo');
