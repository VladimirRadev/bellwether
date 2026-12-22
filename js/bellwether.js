// Bellwether client: keys, signers and transaction flow for the post-quantum smart account.
// Runs unchanged in Node 22+ and in the browser (no fs, no Buffer).
import {
  Address,
  Asset,
  BASE_FEE,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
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
export const none = () => xdr.ScVal.scvVoid();
export const xlmContract = (passphrase) => Asset.native().contractId(passphrase);

/** Contract error codes of `Error` in lib.rs, for readable refusals. */
export const ERRORS = { 1: 'NoHotKey', 2: 'HotKeyNotAllowed', 3: 'DailyLimitExceeded', 4: 'InvalidLimit' };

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
    const name = ERRORS[code] ?? (crypto ? 'BadSignature' : 'HostError');
    super(`refused by the network: ${name}`);
    this.code = name;
    this.detail = detail;
  }
}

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
    this.server = new rpc.Server(rpcUrl);
    this.passphrase = passphrase;
    this.source = source;
  }

  async #build(func, auth = []) {
    const account = await this.server.getAccount(this.source.publicKey());
    return new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: this.passphrase })
      .addOperation(Operation.invokeHostFunction({ func, auth }))
      .setTimeout(120)
      .build();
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
    if (auth.some(isAddressCreds)) {
      if (!signer) throw new Error('this call needs a smart-account signature');
      auth.filter(isAddressCreds).forEach((e) => assertEntryMatches(e, func));
      const validUntil = sim.latestLedger + 100;
      auth = await Promise.all(
        auth.map((e) => (isAddressCreds(e) ? authorizeEntry(e, signer, validUntil, this.passphrase) : e)),
      );
    }
    const tx = await this.#build(func, auth);
    sim = await this.#simulate(tx);
    const prepared = rpc.assembleTransaction(tx, sim).build();
    prepared.sign(this.source);
    const sent = await this.server.sendTransaction(prepared);
    if (sent.status === 'ERROR') throw new Refused(JSON.stringify(sent.errorResult ?? sent));
    const done = await this.server.pollTransaction(sent.hash, { attempts: 30 });
    if (done.status !== 'SUCCESS') throw new Error(`transaction ${sent.hash} ended ${done.status}`);
    return {
      hash: sent.hash,
      ledger: done.ledger,
      result: done.returnValue ? scValToNative(done.returnValue) : undefined,
      cpuInstructions: sim.transactionData.build().resources.instructions,
      txBytes: prepared.toEnvelope().toXdr().length,
      feeCharged: Number(done.resultXdr.feeCharged),
    };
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

  /** Upload the wasm and create a Bellwether account owned by `pqPublicKey`. */
  async deploy(wasm, pqPublicKey, hotPublicKey) {
    const up = await this.send(Operation.uploadContractWasm({ wasm }));
    const created = await this.send(
      Operation.createCustomContract({
        address: new Address(this.source.publicKey()),
        wasmHash: up.result,
        salt: crypto.getRandomValues(new Uint8Array(32)),
        constructorArgs: [bytes(pqPublicKey), hotPublicKey ? bytes(hotPublicKey) : none()],
      }),
    );
    return { contractId: created.result, upload: up, create: created };
  }
}

export async function friendbot(publicKey, url = TESTNET.friendbot) {
  const r = await fetch(`${url}?addr=${encodeURIComponent(publicKey)}`);
  if (!r.ok && r.status !== 400) throw new Error(`friendbot ${r.status}`); // 400 = already funded
}

export { Keypair };
