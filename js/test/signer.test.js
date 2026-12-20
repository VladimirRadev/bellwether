import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { Account, Address, Keypair, Networks, Operation, StrKey, authorizeEntry, hash, xdr } from '@stellar/stellar-sdk';
import { CONTEXT, Client, Refused, hotSigner, pqKeygen, pqSigner, i128, addr } from '../bellwether.js';

const account = StrKey.encodeContract(new Uint8Array(32).fill(9));
const token = StrKey.encodeContract(new Uint8Array(32).fill(3));

// An unsigned entry as simulation returns it: account must authorize token.transfer(account, to, 5).
function unsignedEntry() {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: new Address(account).toScAddress(),
        nonce: 42n,
        signatureExpirationLedger: 0,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: new Address(token).toScAddress(),
          functionName: 'transfer',
          args: [addr(account), addr(Keypair.random().publicKey()), i128(5)],
        }),
      ),
      subInvocations: [],
    }),
  });
}

// The payload __check_auth receives: sha256 of the HashIdPreimage of the signed entry.
function payloadOf(entry, validUntil) {
  const c = entry.credentials.address;
  const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
    new xdr.HashIdPreimageSorobanAuthorization({
      networkId: hash(Networks.TESTNET),
      nonce: c.nonce,
      signatureExpirationLedger: validUntil,
      invocation: entry.rootInvocation,
    }),
  );
  return hash(preimage.toXdr());
}

test('pqSigner writes Pq(sig) that verifies over the auth payload with the context', async () => {
  const pq = pqKeygen();
  const signed = await authorizeEntry(unsignedEntry(), pqSigner(pq.secretKey), 1000, Networks.TESTNET);
  const c = signed.credentials.address;
  assert.equal(c.signatureExpirationLedger, 1000);
  const [tag, sig] = c.signature.vec;
  assert.equal(tag.sym.toString(), 'Pq');
  assert.equal(sig.bytes.value.length, 3309);
  assert.ok(ml_dsa65.verify(sig.bytes.value, payloadOf(signed, 1000), pq.publicKey, { context: CONTEXT }));
  assert.ok(!ml_dsa65.verify(sig.bytes.value, payloadOf(signed, 1000), pq.publicKey), 'no context must fail');
});

test('hotSigner writes Hot(sig) that verifies with Ed25519', async () => {
  const hot = Keypair.random();
  const signed = await authorizeEntry(unsignedEntry(), hotSigner(hot), 77, Networks.TESTNET);
  const [tag, sig] = signed.credentials.address.signature.vec;
  assert.equal(tag.sym.toString(), 'Hot');
  assert.equal(sig.bytes.value.length, 64);
  assert.ok(hot.verify(payloadOf(signed, 77), sig.bytes.value));
});

test('Refused names contract errors and signature failures', () => {
  assert.equal(new Refused('HostError: Error(Contract, #3)').code, 'DailyLimitExceeded');
  assert.equal(new Refused('HostError: Error(Contract, #2)').code, 'HotKeyNotAllowed');
  assert.equal(new Refused('HostError: Error(Crypto, InvalidInput)').code, 'BadSignature');
  const events = [{ event: { data: { vec: [{ type: 'scvError', error: { type: 'sceContract', contractCode: 3 } }] } } }];
  assert.equal(new Refused('HostError: Error(Auth, InvalidAction)', events).code, 'DailyLimitExceeded');
});

// A malicious RPC server answers the first simulation with an entry for a different call
// (here: transfer to someone else). The client must refuse before anything is signed.
test('send refuses to sign auth entries that do not match the operation', async () => {
  const payer = Keypair.random();
  const c = new Client({ source: payer });
  let signed = 0;
  const spy = async () => {
    signed++;
    return { signatureScVal: xdr.ScVal.scvVoid() };
  };
  c.server = {
    getAccount: async () => new Account(payer.publicKey(), '1'),
    simulateTransaction: async () => ({ latestLedger: 10, result: { auth: [unsignedEntry()] }, events: [] }),
  };
  const op = Operation.invokeContractFunction({
    contract: token,
    function: 'transfer',
    args: [addr(account), addr(Keypair.random().publicKey()), i128(5)],
  });
  await assert.rejects(c.send(op, { signer: spy }), /does not match/);
  assert.equal(signed, 0);
});

test('send refuses auth entries that carry sub-invocations', async () => {
  const payer = Keypair.random();
  const c = new Client({ source: payer });
  const e = unsignedEntry();
  const inv = e.rootInvocation;
  e.rootInvocation = new xdr.SorobanAuthorizedInvocation({ function: inv.function, subInvocations: [inv] });
  c.server = {
    getAccount: async () => new Account(payer.publicKey(), '1'),
    simulateTransaction: async () => ({ latestLedger: 10, result: { auth: [e] }, events: [] }),
  };
  const ic = inv.function.contractFn;
  const op = Operation.invokeContractFunction({
    contract: token, function: 'transfer', args: ic.args,
  });
  await assert.rejects(c.send(op, { signer: async () => assert.fail('signed') }), /does not match/);
});
