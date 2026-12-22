import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Account, Address, Keypair, Networks, StrKey, hash, xdr } from '@stellar/stellar-sdk';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { CONTEXT, Client, Refused, addr, bytes, i128, pqKeygen, retry } from '../account.js';
import { openBest, openPrepared } from '../open.js';
import { ATTACKS, replaceKey, stroops, take } from '../story.js';

const account = StrKey.encodeContract(new Uint8Array(32).fill(9));
const token = StrKey.encodeContract(new Uint8Array(32).fill(3));
const wasmHash = new Uint8Array(32).fill(5);

const key = (contract, k) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
  contract: new Address(contract).toScAddress(), key: k, durability: xdr.ContractDataDurability.persistent,
}));
const perToken = (name) => key(account, xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), addr(token)]));
const instance = key(account, xdr.ScVal.scvLedgerKeyContractInstance());

/** A network that simulates every call and answers a submitted transaction with `answer`. */
function network(answer) {
  const payer = Keypair.random();
  const c = new Client({ source: payer });
  const sent = [];
  const asked = [];
  const unsigned = (tx) => new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
      address: new Address(account).toScAddress(), nonce: 42n, signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
    })),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        tx.toEnvelope().v1.tx.operations[0].body.invokeHostFunctionOp.hostFunction.invokeContract),
      subInvocations: [],
    }),
  });
  c.server = {
    getAccount: async () => new Account(payer.publicKey(), '1'),
    getLatestLedger: async () => ({ sequence: 10 }),
    simulateTransaction: async (tx) => ({
      latestLedger: 10, result: { auth: [unsigned(tx)] }, events: [],
      // As a real simulation of the unsigned call: it knows nothing of what __check_auth reads.
      transactionData: { build: () => new xdr.SorobanTransactionData({
        ext: xdr.SorobanTransactionDataExt.v0(),
        resources: new xdr.SorobanResources({ footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }), instructions: 1, diskReadBytes: 1, writeBytes: 1 }),
        resourceFee: 1n,
      }) },
    }),
    getContractData: async () => ({ val: { contractData: { val: { instance: { executable: { wasmHash } } } } } }),
    sendTransaction: async (tx) => { sent.push(tx.toEnvelope().v1.tx); return { status: 'PENDING', hash: 'ab' }; },
    pollTransaction: async () => ({ ledger: 11, ...answer }),
    getTransaction: async (h) => { asked.push(h); return { envelopeXdr: { v1: { tx: sent[0] } } }; },
  };
  return { c, sent, asked };
}
/** The signature in a sent transaction, with the 32 bytes it must cover. */
function signatureOf(tx) {
  const entry = tx.operations[0].body.invokeHostFunctionOp.auth[0];
  const cred = entry.credentials.address;
  const payload = hash(xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(new xdr.HashIdPreimageSorobanAuthorization({
    networkId: hash(Networks.TESTNET), nonce: 42n, signatureExpirationLedger: cred.signatureExpirationLedger, invocation: entry.rootInvocation,
  })).toXdr());
  const [tag, sig] = cred.signature.vec;
  return { kind: tag.sym.toString(), sig: sig.bytes.value, payload };
}
const callOf = (tx) => tx.operations[0].body.invokeHostFunctionOp.hostFunction.invokeContract;
const b64 = (k) => k.toXdr('base64');
const error = (value) => [{ event: { body: { data: { vec: [{ type: 'scvError', error: value }] } } } }];
const session = (c) => ({ account, xlm: token, everyday: Keypair.random(), thief: Keypair.random().publicKey(), thiefClient: c });

test('an attack is submitted, names every entry __check_auth reads, and reports the refusal', async () => {
  const { c, sent } = network({ status: 'FAILED', diagnosticEventsXdr: error({ type: 'sceContract', contractCode: 3 }) });
  const s = session(c);
  assert.deepEqual(await take(s, 100n), { hash: 'ab', ledger: 11, refused: 'DailyLimitExceeded' });
  const { footprint } = sent[0].ext.sorobanData.resources;
  assert.deepEqual(footprint.readOnly.map(b64).sort(), [
    instance, perToken('Limit'), xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: wasmHash })),
  ].map(b64).sort());
  assert.deepEqual(footprint.readWrite.map(b64), [b64(perToken('Spent'))]);
  const { kind, sig, payload } = signatureOf(sent[0]);
  assert.equal(kind, 'Hot');
  assert.ok(s.everyday.verify(payload, sig));
  const call = callOf(sent[0]);
  assert.equal(call.functionName.toString(), 'transfer');
  assert.deepEqual(call.args.map(b64), [addr(account), addr(s.thief), i128(100n)].map(b64));
});

test('an attack that works says so instead of hiding it', async () => {
  const { c } = network({ status: 'SUCCESS' });
  assert.equal((await take(session(c), 5n)).refused, undefined);
});

test('an unanswered transaction is an error, not a refusal', async () => {
  const { c } = network({ status: 'NOT_FOUND' });
  await assert.rejects(take(session(c), 5n), /did not reach the ledger/);
});

test('replay sends the signed authorization from the ledger again, byte for byte', async () => {
  const { c, sent, asked } = network({ status: 'SUCCESS' });
  const first = await take(session(c), 5n);
  await c.replay(first.hash);
  assert.deepEqual(asked, [first.hash]);
  const auth = (tx) => tx.operations[0].body.invokeHostFunctionOp.auth[0].toXdr('base64');
  assert.equal(auth(sent[1]), auth(sent[0]));
});

test('Refused names a signature that was already used', () => {
  assert.equal(new Refused('x', error({ type: 'sceAuth', code: { name: 'scecExistingValue' } })).code, 'SignatureUsed');
});

test('Refused names the first error, not the general ones the network adds after it', () => {
  const events = [...error({ type: 'sceContract', contractCode: 3 }), ...error({ type: 'sceAuth', code: { name: 'scecInvalidAction' } }), ...error({ type: 'sceContract', contractCode: 2 })];
  assert.equal(new Refused('x', events).code, 'DailyLimitExceeded');
});

test('every listed attack makes the call it names, with the key it names', async () => {
  const xlm = (n) => i128(BigInt(n) * 10_000_000n);
  const calls = {
    raise: [account, 'set_daily_limit', (a) => assert.deepEqual(a.map(b64), [addr(token), xlm(1000)].map(b64))],
    swap: [account, 'set_hot_key', (a, s) => assert.notEqual(b64(a[0]), b64(bytes(s.everyday.rawPublicKey())))],
    owner: [account, 'rotate_pq_key', ([key, proof]) => assert.ok(
      ml_dsa65.verify(proof.bytes.value, addr(account).toXdr(), key.bytes.value, { context: CONTEXT }))],
    approve: [token, 'approve', (a, s) => assert.deepEqual(a.slice(0, 3).map(b64), [addr(account), addr(s.thief), xlm(100)].map(b64))],
    forge: [token, 'transfer', (a, s) => assert.deepEqual(a.map(b64), [addr(account), addr(s.thief), xlm(50)].map(b64))],
  };
  assert.deepEqual(ATTACKS.map((a) => a.id), Object.keys(calls));
  for (const a of ATTACKS) {
    assert.ok(a.expected);
    const { c, sent } = network({ status: 'FAILED', diagnosticEventsXdr: error({ type: 'sceContract', contractCode: 2 }) });
    const s = session(c);
    await a.run(s);
    const call = callOf(sent[0]);
    const [contract, name, checkArgs] = calls[a.id];
    assert.equal(b64(xdr.ScVal.scvAddress(call.contractAddress)), b64(addr(contract)));
    assert.equal(call.functionName.toString(), name);
    checkArgs(call.args, s);
    const { kind, sig, payload } = signatureOf(sent[0]);
    if (a.id === 'forge') assert.equal(kind, 'Pq');
    else assert.ok(kind === 'Hot' && s.everyday.verify(payload, sig));
  }
});

test('replaceKey installs a new everyday key with the owner signature', async () => {
  const owner = pqKeygen();
  const s = { account, owner, everyday: Keypair.random() };
  let call;
  s.ownerClient = { call: async (...a) => { call = a; return { hash: 'cd' }; } };
  const r = await replaceKey(s);
  const [contract, name, [key], signer] = call;
  assert.deepEqual([contract, name, b64(key)], [account, 'set_hot_key', b64(bytes(r.everyday.rawPublicKey()))]);
  assert.notEqual(r.everyday.publicKey(), s.everyday.publicKey());
  const payload = new Uint8Array(32).fill(4);
  const { signatureScVal: { vec: [tag, sig] } } = await signer(undefined, payload);
  assert.equal(tag.sym.toString(), 'Pq');
  assert.ok(ml_dsa65.verify(sig.bytes.value, payload, owner.publicKey, { context: CONTEXT }));
});

test('amounts are read exactly', () => {
  assert.deepEqual(['5', '0.5', '0.0000001', '12.34'].map(stroops), [50_000_000n, 5_000_000n, 1n, 123_400_000n]);
});

test('openBest falls back in order and never waits longer than allowed', async () => {
  const no = async () => { throw new Error('no'); };
  const never = () => new Promise(() => {});
  const failed = [];
  const best = (fresh, prepared) => openBest(
    [{ mode: 'fresh', open: fresh, ms: 20 }, { mode: 'prepared', open: prepared, ms: 20 }], (m) => failed.push(m));
  assert.deepEqual(await best(async () => 1, no), { mode: 'fresh', session: 1 });
  assert.deepEqual(await best(never, async () => 2), { mode: 'prepared', session: 2 });
  assert.deepEqual(await best(no, never), { mode: 'recorded' });
  assert.deepEqual(failed, ['fresh', 'fresh', 'prepared']);
});

test('openPrepared skips accounts that were used today or are nearly empty', async () => {
  const XLM = 10_000_000n;
  const make = (left, spent) => ({ account: StrKey.encodeContract(crypto.getRandomValues(new Uint8Array(32))), key: Keypair.random().secret(), payer: Keypair.random().secret(), left, spent });
  const list = [make(100n * XLM, 1n), make(4n * XLM, 0n), make(95n * XLM, 0n)];
  let payer;
  const client = (source) => {
    payer = source.publicKey();
    return { view: async (_, method, who) => (method === 'balance' ? list.find((p) => addr(p.account).toXdr('base64') === who.toXdr('base64')).left : list.find((p) => p.account === _).spent) };
  };
  const down = async () => { throw new Error('friendbot 503'); };
  const s = await openPrepared(list, { faucet: down, client });
  assert.equal(s.account, list[2].account);
  assert.equal(payer, Keypair.fromSecret(list[2].payer).publicKey(), 'the published payer pays when the faucet is down');
  await openPrepared(list, { faucet: async () => {}, client });
  assert.notEqual(payer, Keypair.fromSecret(list[2].payer).publicKey());
  await assert.rejects(openPrepared(list.slice(0, 2), { faucet: down, client }), /free today/);
  // Somebody closed one published payer: the others still work.
  const dead = Keypair.fromSecret(list[0].payer).publicKey();
  list[0].spent = 0n;
  const broken = (source) => (source.publicKey() === dead ? { view: async () => { throw new Error('Account not found'); } } : client(source));
  for (let i = 0; i < 20; i++) assert.equal((await openPrepared(list, { faucet: down, client: broken })).account, list[2].account);
});

test('the wasm the page ships is the one named in the README', async () => {
  const { readFile } = await import('node:fs/promises');
  const wasm = await readFile(new URL('../../contracts/account/bellwether_account.wasm', import.meta.url));
  const readme = await readFile(new URL('../../README.md', import.meta.url), 'utf8');
  assert.ok(readme.includes(Buffer.from(hash(wasm)).toString('hex')));
});

test('a busy server is asked again, a clear answer is not', async () => {
  const failing = (times, message) => {
    const calls = { n: 0 };
    return [calls, async () => { calls.n++; if (calls.n <= times) throw new Error(message); return 'ok'; }];
  };
  const [busy, askBusy] = failing(2, 'preflight queue full; retry later');
  assert.equal(await retry(askBusy, 1), 'ok');
  assert.equal(busy.n, 3);
  const [down, askDown] = failing(99, 'fetch failed');
  await assert.rejects(retry(askDown, 1), /fetch failed/);
  assert.equal(down.n, 4);
  const [gone, askGone] = failing(99, 'Account not found: GABC');
  await assert.rejects(retry(askGone, 1), /not found/);
  assert.equal(gone.n, 1);
});

test('a transaction is sent again while the network is busy, and only once more if it already arrived', async () => {
  const { c } = network({ status: 'SUCCESS' });
  const answers = ['TRY_AGAIN_LATER', 'DUPLICATE'];
  const hashes = [];
  c.server.sendTransaction = async (tx) => { hashes.push(Buffer.from(tx.hash()).toString('hex')); return { status: answers.shift(), hash: 'ab' }; };
  assert.equal((await take(session(c), 5n)).refused, undefined);
  assert.equal(hashes.length, 2);
  assert.equal(hashes[0], hashes[1]);
});
