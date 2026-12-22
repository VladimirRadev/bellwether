// The Stolen Key story on Stellar testnet with friendbot funds only: make an account, give its
// everyday key to a thief, let the thief try everything, then replace the key. The CLI and the
// browser page run the same code.
import { Asset, Operation } from '@stellar/stellar-sdk';
import {
  Client, Keypair, TESTNET, addr, bytes, friendbot, hotSigner, i128, pqKeygen, pqSigner, rotationProof, u32, xlmContract,
} from './account.js';

export const XLM = 10_000_000n; // stroops per XLM
export const START = 100n; // XLM in a fresh account
export const LIMIT = 5n; // XLM per UTC day the everyday key may send

/** "0.5" -> 5000000n */
export function stroops(text) {
  const [whole, part = ''] = text.split('.');
  return BigInt(whole) * XLM + BigInt(part.padEnd(7, '0'));
}

const invoke = (contract, fn, args) => Operation.invokeContractFunction({ contract, function: fn, args });

/**
 * A fresh account: the owner holds an ML-DSA-65 key, the everyday key is Ed25519 and capped.
 * `record(step, result)` is called for every transaction.
 */
export async function openAccount(wasm, record = () => {}, everyday = Keypair.random()) {
  const [payer, bank, thief] = [Keypair.random(), Keypair.random(), Keypair.random()];
  const owner = pqKeygen();
  await Promise.all([payer, bank, thief].map((k) => friendbot(k.publicKey())));
  const xlm = xlmContract(TESTNET.passphrase);
  const ownerClient = new Client({ source: payer });
  const { contractId: account, upload, create } = await ownerClient.deploy(wasm, owner.publicKey, everyday.rawPublicKey());
  if (upload) record('upload the contract code', upload);
  record('create the account with both keys', create);
  const s = { account, xlm, owner, everyday, thief: thief.publicKey(), ownerClient, thiefClient: new Client({ source: thief }), left: START * XLM };
  // Two source accounts, so both transactions can enter the same ledger.
  await Promise.all([
    new Client({ source: bank }).call(xlm, 'transfer', [addr(bank.publicKey()), addr(account), i128(START * XLM)])
      .then((r) => record(`put ${START} XLM in`, r)),
    ownerClient.call(account, 'set_daily_limit', [addr(xlm), i128(LIMIT * XLM)], pqSigner(owner.secretKey))
      .then((r) => record(`owner allows the everyday key ${LIMIT} XLM a day (ML-DSA signature)`, r)),
  ]);
  return s;
}

export const balance = (s) => s.thiefClient.view(s.xlm, 'balance', addr(s.account));

const steal = (s, op, signer = hotSigner(s.everyday)) => s.thiefClient.attack(s.account, op, signer);

/** The thief sends `stroops` of `token` to himself (or `to`) with the everyday key. */
export const take = (s, stroops, token = s.xlm, to = s.thief) => steal(s, invoke(token, 'transfer', [addr(s.account), addr(to), i128(stroops)]));

/** What a thief with the everyday key can try besides taking money; every one must be refused. */
export const ATTACKS = [
  { id: 'raise', name: 'Raise the daily limit to 1,000 XLM', expected: 'HotKeyNotAllowed',
    run: (s) => steal(s, invoke(s.account, 'set_daily_limit', [addr(s.xlm), i128(1000n * XLM)])) },
  { id: 'swap', name: 'Put my own everyday key in', expected: 'HotKeyNotAllowed',
    run: (s) => steal(s, invoke(s.account, 'set_hot_key', [bytes(Keypair.random().rawPublicKey())])) },
  { id: 'owner', name: 'Make myself the owner', expected: 'HotKeyNotAllowed',
    run: (s) => {
      const mine = pqKeygen();
      return steal(s, invoke(s.account, 'rotate_pq_key', [bytes(mine.publicKey), bytes(rotationProof(s.account, mine.secretKey))]));
    } },
  { id: 'approve', name: 'Allow myself to collect the money later', expected: 'HotKeyNotAllowed',
    run: async (s) => {
      const { sequence } = await s.thiefClient.server.getLatestLedger();
      return steal(s, invoke(s.xlm, 'approve', [addr(s.account), addr(s.thief), i128(START * XLM), u32(sequence + 1000)]));
    } },
  { id: 'forge', name: "Fake the owner's signature and take 50 XLM", expected: 'BadSignature',
    run: (s) => steal(s, invoke(s.xlm, 'transfer', [addr(s.account), addr(s.thief), i128(50n * XLM)]), pqSigner(pqKeygen().secretKey)) },
];

/** The owner gives the account a new everyday key; the stolen one stops working in that transaction. */
export async function replaceKey(s) {
  const fresh = Keypair.random();
  const r = await s.ownerClient.call(s.account, 'set_hot_key', [bytes(fresh.rawPublicKey())], pqSigner(s.owner.secretKey));
  return { ...r, everyday: fresh };
}

/** `npm run demo`: every step once, on a new account. Stops at the first answer that is not the expected one. */
export async function runStory(wasm, log = console.log) {
  const evidence = { network: 'testnet', startedAt: new Date().toISOString(), steps: [] };
  const link = (h) => `${TESTNET.explorer}/tx/${h}`;
  const record = (step, { hash, ledger, refused, cpuInstructions, txBytes, feeCharged }, by = 'owner') => {
    evidence.steps.push({ step, by, hash, ledger, refused, cpuInstructions, txBytes, feeCharged, link: link(hash) });
    log(`  ${refused ? 'REFUSED' : 'ok     '}  ${step}${refused ? `  -> ${refused}` : ''}\n           ${link(hash)}`);
  };
  const attack = async (step, expected, promise) => {
    const r = await promise;
    record(step, r, 'thief');
    if (r.refused !== expected) throw new Error(`${step}: expected ${expected ?? 'success'}, the network said ${r.refused ?? 'success'}`);
    return r;
  };

  log('1. A new account with 100 test XLM');
  const s = await openAccount(wasm, record);
  evidence.account = s.account;
  evidence.accountLink = `${TESTNET.explorer}/contract/${s.account}`;
  log(`           ${evidence.accountLink}`);
  const gold = await secondToken(s, record);

  log('2. The thief has the everyday private key');
  await attack('take everything (100 XLM)', 'DailyLimitExceeded', take(s, START * XLM));
  const first = await attack('take 1 XLM', undefined, take(s, XLM));
  await attack('send the same signed payment again', 'SignatureUsed', s.thiefClient.replay(first.hash));
  for (let n = 2n; n <= LIMIT; n++) await attack(`take 1 XLM more (${n} of ${LIMIT} today)`, undefined, take(s, XLM));
  await attack('take 1 XLM more (6 of 5)', 'DailyLimitExceeded', take(s, XLM));
  await attack('take the smallest amount there is (0.0000001 XLM)', 'DailyLimitExceeded', take(s, 1n));
  // To its issuer, who can always receive it: the thief has no trustline for GOLD.
  await attack('send away another token the account holds (1 GOLD)', 'HotKeyNotAllowed', take(s, XLM, gold.id, gold.issuer));
  for (const a of ATTACKS) await attack(a.name, a.expected, a.run(s));
  evidence.stolenXlm = Number(START * XLM - (await balance(s))) / Number(XLM);
  if (evidence.stolenXlm !== Number(LIMIT)) throw new Error(`the thief got ${evidence.stolenXlm} XLM instead of ${LIMIT}`);
  log(`   The thief got ${evidence.stolenXlm} of ${START} XLM.`);

  log('3. The owner replaces the everyday key');
  record('owner replaces the everyday key (ML-DSA signature)', await replaceKey(s));
  await attack('take 1 XLM with the stolen key', 'BadSignature', take(s, XLM));
  const pay = (signer, xlm) => s.ownerClient.call(s.xlm, 'transfer', [addr(s.account), addr(s.thief), i128(xlm * XLM)], signer);
  record('owner pays 20 XLM, no limit (ML-DSA signature)', await pay(pqSigner(s.owner.secretKey), 20n));
  const next = pqKeygen();
  record('owner replaces the owner key too', await s.ownerClient.call(s.account, 'rotate_pq_key',
    [bytes(next.publicKey), bytes(rotationProof(s.account, next.secretKey))], pqSigner(s.owner.secretKey)));
  await attack('take 1 XLM with the old owner key', 'BadSignature',
    steal(s, invoke(s.xlm, 'transfer', [addr(s.account), addr(s.thief), i128(XLM)]), pqSigner(s.owner.secretKey)));

  evidence.finishedAt = new Date().toISOString();
  return evidence;
}

/** A second token (GOLD) in the account, with no limit set for it. */
async function secondToken(s, record) {
  const issuer = Keypair.random();
  await friendbot(issuer.publicKey());
  const asset = new Asset('GOLD', issuer.publicKey());
  const c = new Client({ source: issuer });
  await c.send(Operation.createStellarAssetContract({ asset }));
  const id = asset.contractId(TESTNET.passphrase);
  record('put 100 GOLD in, no limit set for it', await c.call(id, 'mint', [addr(s.account), i128(100n * XLM)]));
  return { id, issuer: issuer.publicKey() };
}
