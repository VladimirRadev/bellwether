// Stolen Key client: keys, signers and transaction flow for the smart account.
// Runs unchanged in Node 22+ and in the browser (no fs, no Buffer).
import {
  Address,
  Asset,
  BASE_FEE,
  Keypair,
  Networks,
  Operation,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  authorizeEntry,
  hash,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

/** FIPS 204 context string; must equal ML_DSA_CONTEXT in contracts/account/src/lib.rs. */
export const CONTEXT = new TextEncoder().encode('bellwether/v1');

export const TESTNET = {
  rpcUrl: 'https://soroban-testnet.stellar.org',
  passphrase: Networks.TESTNET,
  friendbot: 'https://friendbot.stellar.org',
  explorer: 'https://stellar.expert/explorer/testnet',
};

/** ML-DSA-65 key pair from a 32-byte seed (random when omitted). Public key 1952 B. */
export function pqKeygen(seed = crypto.getRandomValues(new Uint8Array(32))) {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { seed, publicKey, secretKey };
}

/** ScVal of the contract's `Signature` enum: `Pq(BytesN<3309>)` or `Hot(BytesN<64>)`. */
export function signatureScVal(kind, bytes) {
  return xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(kind), xdr.ScVal.scvBytes(bytes)]);
}

/** Signing callback for `authorizeEntry`: ML-DSA-65 over the 32-byte Soroban auth payload. */
export const pqSigner = (secretKey) => async (_preimage, payload) => ({
  signatureScVal: signatureScVal('Pq', ml_dsa65.sign(payload, secretKey, { context: CONTEXT })),
});

/** `rotate_pq_key` proof: the new key signs the account address (ScVal XDR), as lib.rs checks. */
export const rotationProof = (accountId, newSecretKey) =>
  ml_dsa65.sign(new Address(accountId).toScVal().toXdr(), newSecretKey, { context: CONTEXT });

/** Signing callback for `authorizeEntry`: Ed25519 hot key (limited to daily token transfers). */
export const hotSigner = (keypair) => async (_preimage, payload) => ({
  signatureScVal: signatureScVal('Hot', keypair.sign(payload)),
});

export const bytes = (b) => xdr.ScVal.scvBytes(b);
export const addr = (a) => new Address(a).toScVal();
export const i128 = (n) => nativeToScVal(BigInt(n), { type: 'i128' });
export const u32 = (n) => nativeToScVal(n, { type: 'u32' });
export const none = () => xdr.ScVal.scvVoid();
export const xlmContract = (passphrase) => Asset.native().contractId(passphrase);

/** Contract error codes of `Error` in lib.rs, and the token's own code for too little money. */
export const ERRORS = { 1: 'NoHotKey', 2: 'HotKeyNotAllowed', 3: 'DailyLimitExceeded', 4: 'InvalidLimit', 10: 'BalanceTooLow' };

// First contract error code in the diagnostic events (the host reports only Error(Auth, ...)).
// shortcut: takes the first error of any contract, so a token's own #2/#3 would read as ours;
// match the emitting contract ID if a caller ever needs to tell them apart.
function firstError(node, seen = new Set()) {
  if (!node || typeof node !== 'object' || seen.has(node)) return undefined;
  seen.add(node);
  if (typeof node.type === 'string' && node.type.startsWith('sce')) return node;
  for (const v of Object.values(node)) {
    const e = firstError(v, seen);
    if (e) return e;
  }
}

export class Refused extends Error {
  constructor(detail, events = []) {
    const e = firstError(events);
    const code = e?.type === 'sceContract' ? e.contractCode : /Error\(Contract, #(\d+)\)/.exec(detail)?.[1];
    const crypto = e?.type === 'sceCrypto' || /Error\(Crypto/.test(detail);
    const used = e?.type === 'sceAuth' && e.code?.name === 'scecExistingValue'; // the nonce is already spent
    const name = ERRORS[code] ?? (crypto ? 'BadSignature' : used ? 'SignatureUsed' : 'HostError');
    super(`refused by the network: ${name}`);
    this.code = name;
    this.detail = detail;
  }
}

/** Ask again (after 1, 2 and 4 s) when a server is busy or unreachable. Only for calls that are safe to repeat. */
export async function retry(call, wait = 1000) {
  for (let n = 0; ; n++) {
    try {
      return await call();
    } catch (e) {
      if (n === 3 || !/busy|queue full|retry later|fetch|network|timeout|\b(429|50\d)\b/i.test(e.message)) throw e;
      await new Promise((done) => setTimeout(done, wait * 2 ** n));
    }
  }
}

// Every method used here may be repeated: reads, and sending the same signed transaction again.
const patient = (server) => new Proxy(server, {
  get: (target, name) => (typeof target[name] === 'function' ? (...args) => retry(() => target[name](...args)) : target[name]),
});

const isAddressCreds = (entry) => entry.credentials.type !== 'sorobanCredentialsSourceAccount';

// The RPC server proposes the auth entries, so it is not trusted: sign an entry only when it
// authorizes exactly the operation's own contract call and nothing nested under it.
function assertEntryMatches(entry, func) {
  const want = func.type === 'hostFunctionTypeInvokeContract'
    && xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(func.invokeContract).toXdr('base64');
  const inv = entry.rootInvocation;
  if (!want || inv.subInvocations.length > 0 || inv.function.toXdr('base64') !== want) {
    throw new Error('auth entry from the RPC server does not match the operation; refusing to sign');
  }
}

export class Client {
  /** @param {{rpcUrl:string, passphrase:string, source:Keypair}} opts source pays fees */
  constructor({ rpcUrl = TESTNET.rpcUrl, passphrase = TESTNET.passphrase, source }) {
    this.server = patient(new rpc.Server(rpcUrl));
    this.passphrase = passphrase;
    this.source = source;
  }

  async #build(func, auth = [], { sorobanData } = {}) {
    const account = await this.server.getAccount(this.source.publicKey());
    const b = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: this.passphrase })
      .addOperation(Operation.invokeHostFunction({ func, auth }))
      .setTimeout(120);
    return (sorobanData ? b.setSorobanData(sorobanData) : b).build();
  }

  #sign(auth, func, signer, latestLedger) {
    if (!signer) throw new Error('this call needs a smart-account signature');
    auth.filter(isAddressCreds).forEach((e) => assertEntryMatches(e, func));
    const validUntil = latestLedger + 100;
    return Promise.all(
      auth.map((e) => (isAddressCreds(e) ? authorizeEntry(e, signer, validUntil, this.passphrase) : e)),
    );
  }

  async #submit(tx) {
    tx.sign(this.source);
    const sent = await retry(async () => {
      const r = await this.server.sendTransaction(tx);
      if (r.status === 'TRY_AGAIN_LATER') throw new Error('the network is busy, try again');
      return r;
    });
    if (sent.status === 'ERROR') throw new Refused(JSON.stringify(sent.errorResult));
    return { hash: sent.hash, done: await this.server.pollTransaction(sent.hash, { attempts: 30 }) };
  }

  async #simulate(tx) {
    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) throw new Refused(sim.error, sim.events);
    return sim;
  }

  /**
   * Simulate, sign every address-credential auth entry with `signer`, simulate again so the
   * resources include `__check_auth`, then sign the envelope with the fee payer and submit.
   * @param {xdr.Operation} op an invokeHostFunction operation (e.g. from Operation.invokeContractFunction)
   */
  async send(op, { signer } = {}) {
    const func = op.body.invokeHostFunctionOp.hostFunction;
    let sim = await this.#simulate(await this.#build(func));
    let auth = sim.result?.auth ?? [];
    if (auth.some(isAddressCreds)) auth = await this.#sign(auth, func, signer, sim.latestLedger);
    const tx = await this.#build(func, auth);
    sim = await this.#simulate(tx);
    const prepared = rpc.assembleTransaction(tx, sim).build();
    const { hash: txHash, done } = await this.#submit(prepared);
    if (done.status !== 'SUCCESS') throw new Error(`transaction ${txHash} ended ${done.status}`);
    return {
      hash: txHash,
      ledger: done.ledger,
      result: done.returnValue ? scValToNative(done.returnValue) : undefined,
      cpuInstructions: sim.transactionData.build().resources.instructions,
      txBytes: prepared.toEnvelope().toXdr().length,
      feeCharged: Number(done.resultXdr.feeCharged),
    };
  }

  /**
   * Attack `account`: sign `op` with a stolen key and submit it even when simulation says no, so the
   * answer comes from the validators and a refusal is a failed transaction anyone can open.
   * Returns `{ hash, ledger, refused }`; `refused` is the reason, or undefined when the call worked.
   */
  async attack(account, op, signer) {
    const func = op.body.invokeHostFunctionOp.hostFunction;
    const sim = await this.#simulate(await this.#build(func));
    const auth = await this.#sign(sim.result.auth, func, signer, sim.latestLedger);
    // Simulation cannot list the ledger entries of a refused call, so name what __check_auth touches.
    const contract = new Address(account).toScAddress();
    const { executable } = (await this.server.getContractData(account, xdr.ScVal.scvLedgerKeyContractInstance()))
      .val.contractData.val.instance;
    const entry = (key) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract, key, durability: xdr.ContractDataDurability.persistent,
    }));
    const token = xdr.ScVal.scvAddress(func.invokeContract.contractAddress);
    const perToken = (name) => entry(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), token]));
    const data = new SorobanDataBuilder(sim.transactionData.build());
    const has = new Set([...data.getReadOnly(), ...data.getReadWrite()].map((k) => k.toXdr('base64')));
    const missing = (keys) => keys.filter((k) => !has.has(k.toXdr('base64')));
    data.appendFootprint(
      missing([
        entry(xdr.ScVal.scvLedgerKeyContractInstance()),
        xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: executable.wasmHash })),
        perToken('Limit'),
      ]),
      missing([perToken('Spent')]),
    );
    return this.#force(func, auth, data);
  }

  /** Copy the signed authorization of an earlier transaction from the public ledger and use it again. */
  async replay(txHash) {
    const { envelopeXdr } = await this.server.getTransaction(txHash);
    const { operations, ext } = envelopeXdr.v1.tx;
    const { hostFunction, auth } = operations[0].body.invokeHostFunctionOp;
    return this.#force(hostFunction, auth, new SorobanDataBuilder(ext.sorobanData));
  }

  async #force(func, auth, data) {
    const fee = 1_000_000_000n; // 100 test XLM is far above what these calls need; the unused part is refunded
    const sorobanData = data.setResources(20_000_000, 60_000, 20_000).setResourceFee(fee).build();
    const { hash: txHash, done } = await this.#submit(await this.#build(func, auth, { sorobanData }));
    if (done.status === 'NOT_FOUND') throw new Error(`transaction ${txHash} did not reach the ledger in time`);
    const refused = done.status === 'SUCCESS' ? undefined : new Refused(txHash, done.diagnosticEventsXdr).code;
    return { hash: txHash, ledger: done.ledger, refused };
  }

  /** Read-only call: simulate and decode the return value. */
  async view(contract, method, ...args) {
    const op = Operation.invokeContractFunction({ contract, function: method, args });
    const sim = await this.#simulate(await this.#build(op.body.invokeHostFunctionOp.hostFunction));
    return scValToNative(sim.result.retval);
  }

  call(contract, method, args, signer) {
    return this.send(Operation.invokeContractFunction({ contract, function: method, args }), { signer });
  }

  /** Create an account owned by `pqPublicKey`; uploads the wasm only when the network does not have it. */
  async deploy(wasm, pqPublicKey, hotPublicKey) {
    const wasmHash = hash(wasm);
    const code = xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: wasmHash }));
    const known = (await this.server.getLedgerEntries(code)).entries.length > 0;
    const up = known ? undefined : await this.send(Operation.uploadContractWasm({ wasm }));
    const created = await this.send(
      Operation.createCustomContract({
        address: new Address(this.source.publicKey()),
        wasmHash,
        salt: crypto.getRandomValues(new Uint8Array(32)),
        constructorArgs: [bytes(pqPublicKey), hotPublicKey ? bytes(hotPublicKey) : none()],
      }),
    );
    return { contractId: created.result, upload: up, create: created };
  }
}

export const friendbot = (publicKey, url = TESTNET.friendbot) => retry(async () => {
  const r = await fetch(`${url}?addr=${encodeURIComponent(publicKey)}`, { signal: AbortSignal.timeout(20_000) });
  if (!r.ok && r.status !== 400) throw new Error(`friendbot ${r.status}`); // 400 = already funded
});

export { Keypair };
