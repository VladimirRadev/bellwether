import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Account, Address, Keypair, Networks, StrKey, hash, xdr } from '@stellar/stellar-sdk';
import { Client, Refused, addr, i128 } from '../account.js';
import { openBest, openPrepared } from '../open.js';
import { ATTACKS, take } from '../story.js';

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
    getTransaction: async () => ({ envelopeXdr: { v1: { tx: sent[0] } } }),
  };
  return { c, sent };
}
const error = (value) => [{ event: { body: { data: { vec: [{ type: 'scvError', error: value }] } } } }];
const session = (c) => ({ account, xlm: token, everyday: Keypair.random(), thief: Keypair.random().publicKey(), thiefClient: c });

test('an attack is submitted, names every entry __check_auth reads, and reports the refusal', async () => {
  const { c, sent } = network({ status: 'FAILED', diagnosticEventsXdr: error({ type: 'sceContract', contractCode: 3 }) });
  const s = session(c);
  assert.deepEqual(await take(s, 100n), { hash: 'ab', ledger: 11, refused: 'DailyLimitExceeded' });
  const { footprint } = sent[0].ext.sorobanData.resources;
  const b64 = (k) => k.toXdr('base64');
  assert.deepEqual(footprint.readOnly.map(b64).sort(), [
    instance, perToken('Limit'), xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: wasmHash })),
  ].map(b64).sort());
  assert.deepEqual(footprint.readWrite.map(b64), [b64(perToken('Spent'))]);
  const { hostFunction, auth } = sent[0].operations[0].body.invokeHostFunctionOp;
  const cred = auth[0].credentials.address;
  const payload = hash(xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(new xdr.HashIdPreimageSorobanAuthorization({
    networkId: hash(Networks.TESTNET), nonce: 42n, signatureExpirationLedger: cred.signatureExpirationLedger, invocation: auth[0].rootInvocation,
  })).toXdr());
  const [tag, sig] = cred.signature.vec;
  assert.equal(tag.sym.toString(), 'Hot');
  assert.ok(s.everyday.verify(payload, sig.bytes.value));
  assert.equal(b64(hostFunction.invokeContract.args[2]), b64(i128(100n)));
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
  const { c, sent } = network({ status: 'SUCCESS' });
  const first = await take(session(c), 5n);
  await c.replay(first.hash);
  const auth = (tx) => tx.operations[0].body.invokeHostFunctionOp.auth[0].toXdr('base64');
  assert.equal(auth(sent[1]), auth(sent[0]));
});

test('Refused names a signature that was already used', () => {
  assert.equal(new Refused('x', error({ type: 'sceAuth', code: { name: 'scecExistingValue' } })).code, 'SignatureUsed');
});

test('every listed attack aims at the account and expects a refusal', async () => {
  const calls = { raise: 'set_daily_limit', swap: 'set_hot_key', owner: 'rotate_pq_key', approve: 'approve', forge: 'transfer' };
  assert.deepEqual(ATTACKS.map((a) => a.id), Object.keys(calls));
  for (const a of ATTACKS) {
    assert.ok(a.expected);
    const { c, sent } = network({ status: 'FAILED', diagnosticEventsXdr: error({ type: 'sceContract', contractCode: 2 }) });
    await a.run(session(c));
    const { invokeContract } = sent[0].operations[0].body.invokeHostFunctionOp.hostFunction;
    assert.equal(invokeContract.functionName.toString(), calls[a.id]);
  }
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
  await assert.rejects(openPrepared(list.slice(0, 2), { faucet: down, client }), /used today/);
});

test('the wasm the page ships is the one named in the README', async () => {
  const { readFile } = await import('node:fs/promises');
  const wasm = await readFile(new URL('../../contracts/account/bellwether_account.wasm', import.meta.url));
  const readme = await readFile(new URL('../../README.md', import.meta.url), 'utf8');
  assert.ok(readme.includes(Buffer.from(hash(wasm)).toString('hex')));
});
