# Bellwether

**A post-quantum smart account for Stellar.** The owner key is ML-DSA-65 (NIST FIPS 204), and every
signature is checked on-chain by the `ml_dsa_65_verify` host function that Protocol 30 "Bell"
(CAP-87) added in November 2026. An optional Ed25519 hot key covers small daily payments, and the
contract caps what it can ever spend.

[**Try it in your browser**](https://vladimirradev.github.io/bellwether/): it creates the keys in
your tab, deploys a fresh account on testnet and runs every rule below. It takes about one minute.
Each step links to its transaction.

Built for Stellar Hacks: Full Orbit (December 2026). Testnet only. MIT licence.

## For judges: 60 seconds

| Criterion | Where to look |
|---|---|
| Working product | [Live page](https://vladimirradev.github.io/bellwether/) or `npm run demo`: 8 testnet transactions and 4 refusals, all listed in the [testnet evidence](#testnet-evidence) table |
| Innovation | One of the first Soroban accounts to use the Protocol 30 ML-DSA host function. It is a real `__check_auth` account, so **any** contract's `require_auth` accepts it unchanged |
| Market fit | Every `G…` address *is* its Ed25519 public key, so every Stellar balance is exposed to a future quantum computer. Bellwether gives treasuries and long-term holders a place to move funds to now |
| Code quality | 24 Rust tests (rejection paths included), 7 JS tests, one ML-DSA test vector shared by Rust and JS, clippy `-D warnings`, CI on every pull request and on `main` |

## The problem

A Stellar account address (`G…`) is the Ed25519 public key itself. A large enough quantum computer
can work out an Ed25519 private key from its public key (Shor's algorithm). On that day every
classic account can be drained, and the attacker does not need any earlier transaction from the
victim. Waiting for the network to migrate is a risk for funds that must stay safe for years:
treasuries, foundations, custodians and savings.

## What Bellwether does

The account is a Soroban contract. Whenever anything calls `require_auth()` on its address, the
host runs the account's `__check_auth`. It accepts two kinds of signature over the 32-byte Soroban
authorization payload:

| Signature | Key | What it may authorize |
|---|---|---|
| `Pq(BytesN<3309>)` | ML-DSA-65 owner key (public key 1952 B) | Everything: payments, any contract call, limits, hot-key changes, key rotation |
| `Hot(BytesN<64>)` | Ed25519 hot key (optional) | Only `transfer(from = this account, to, amount > 0)` on a token the owner gave a daily limit, while today's total (UTC day of the ledger time) stays within that limit. Every transfer in one authorization counts |

The hot key can never call the account's own functions, `approve`, `burn`, or anything that is not
a `transfer`. If a quantum attacker breaks the hot key, the most they can take is the daily limit
per token for each UTC day until the owner removes the key with a post-quantum signature (twice
the limit across 00:00 UTC). With no hot key set, the
account has no Ed25519 exposure at all.

Owner functions (each needs the account's own authorization, which only `Pq` can give):

- `rotate_pq_key(new_key, proof)`: replace the ML-DSA-65 owner key. `proof` is the new key's
  signature over the account address, checked on-chain, so a mistyped key cannot lock the account.
  The old key stops working at once.
- `set_hot_key(Some(key) | None)`: add, replace or remove the hot key.
- `set_daily_limit(token, amount)`: set the hot key's daily allowance for one token (0 removes it).

Views: `pq_key`, `hot_key`, `daily_limit(token)`, `spent_today(token)`. Events: `PqKeyRotated`,
`HotKeySet`, `DailyLimitSet`, `HotSpend`.

Signatures use the FIPS 204 context string `bellwether/v1`. It keeps a Bellwether signature from
being valid for any other system that uses the same ML-DSA key.

## How to run

You need Node 22.12 or newer, Rust with the `wasm32v1-none` target, and Stellar CLI 30 or newer
(soroban-sdk 30 refuses to build a contract without it).

```sh
npm ci --ignore-scripts
npm run build:contract   # stellar contract build
npm run demo             # testnet, friendbot funds, ~1 minute; writes evidence/testnet-run.json
```

Tests:

```sh
cargo test               # 24 contract tests
npm test                 # 7 client tests
```

Browser page, served locally: `npm run build:web`, then serve `web/dist/` with any static server.

Use it from your own code (`js/bellwether.js`, works in Node and the browser):

```js
import { Client, Keypair, pqKeygen, pqSigner, addr, i128, xlmContract, TESTNET } from './js/bellwether.js';

const owner = pqKeygen();                                       // ML-DSA-65, keep owner.seed safe
const client = new Client({ source: feePayerKeypair });         // pays fees only, cannot move funds
const { contractId } = await client.deploy(wasm, owner.publicKey);
await client.call(xlmContract(TESTNET.passphrase), 'transfer',
  [addr(contractId), addr(to), i128(10_000_000n)], pqSigner(owner.secretKey));
```

`Client.send` simulates the call, checks that every authorization entry the RPC server returned
covers exactly this call and nothing nested under it (the server is not trusted), signs those entries
with the chosen signer, simulates again so the resource numbers include the cost of `__check_auth`, then signs the
envelope with the fee payer and submits it.

## Testnet evidence

Account [`CD5NUD25C4JLPRP5KN5M7GP25BG2W5MTZGWJQMZQZ3L72QYY5RWDQCHB`](https://stellar.expert/explorer/testnet/contract/CD5NUD25C4JLPRP5KN5M7GP25BG2W5MTZGWJQMZQZ3L72QYY5RWDQCHB),
run of 20 Dec 2026 (`evidence/testnet-run.json`). Every run of `npm run demo` or the web page
deploys a new account, so your run will show new hashes.

| Step | Transaction | CPU instructions | Fee (stroops) |
|---|---|---:|---:|
| upload wasm | [b61ec4b249…](https://stellar.expert/explorer/testnet/tx/b61ec4b249df3c72d4104b80bd5daf9039851a6ec216592dd9de78c32ba61678) | 9,730,311 | 52,890,168 |
| create account (constructor stores both keys) | [626ce69255…](https://stellar.expert/explorer/testnet/tx/626ce69255379e33042efae0ce28dcce4d24edf7f120e206c4d52f32626cd83b) | 1,117,706 | 1,595,325 |
| fund 100 XLM | [e341beb3bf…](https://stellar.expert/explorer/testnet/tx/e341beb3bf9ff5424ff615d281f587b08dad2f89af88f8faef08b688208c47df) | 245,621 | 708,885 |
| set_daily_limit 5 XLM (ML-DSA) | [843265021e…](https://stellar.expert/explorer/testnet/tx/843265021e19ad8b568576bb228da06a08fea32608cbcfec0bf2fd8bd01e901c) | 3,939,808 | 121,721 |
| transfer 10 XLM (ML-DSA) | [5e901c1a32…](https://stellar.expert/explorer/testnet/tx/5e901c1a32e215b8ebd0c60fcd7cf644d22002ce0ebb509c21f5117e301fae84) | 3,626,690 | 17,727 |
| transfer 3 XLM (hot key) | [e7efb8b7b6…](https://stellar.expert/explorer/testnet/tx/e7efb8b7b68c76bc68d616f0814b128fee9511bc0fed68718d6400d5bacfed33) | 1,872,712 | 156,885 |
| transfer 3 XLM more (hot key, 6 > 5) | refused: `DailyLimitExceeded` | | |
| set_daily_limit via hot key | refused: `HotKeyNotAllowed` | | |
| set_hot_key via hot key | refused: `HotKeyNotAllowed` | | |
| rotate_pq_key (old ML-DSA key) | [e3abd365c7…](https://stellar.expert/explorer/testnet/tx/e3abd365c7ba17c09270d6f526ac4e8b7127406007b298247ca741d6c92322d5) | 7,240,400 | 39,434 |
| transfer with the retired key | refused: `BadSignature` | | |
| transfer 1 XLM (new ML-DSA key) | [2983af42f3…](https://stellar.expert/explorer/testnet/tx/2983af42f3ee9938df163a10a013270eb3a7dc8422ac6e18e55c73f80e97a1f5) | 3,626,690 | 17,727 |

What the numbers say:

- A post-quantum payment costs 3.6 million CPU instructions and 0.0018 XLM in fees. The
  transaction is 4,264 bytes, because the ML-DSA-65 signature alone is 3,309 bytes.
- A hot-key payment costs 1.9 million instructions and 1,240 bytes. Its fee above includes creating
  the day's spending record, which happens once per token.
- The upload, funding and create fees are high because they create new ledger entries (the
  contract code, the account's token balance and the contract instance) and pay rent for them.
- Key rotation costs 7.2 million instructions: the owner's signature and the new key's proof are
  both verified with ML-DSA-65.

## Security model and honest limits

- **Not audited.** Testnet only. Do not put real funds in it.
- **The fee payer is a classic Ed25519 account.** It signs only the transaction envelope, so it can
  never move the smart account's funds. A quantum attacker who breaks it can only spend the fee
  payer's own XLM. Any relayer can be the fee payer.
- **The hot key is not quantum-safe.** That is the trade-off: its worst-case loss is the daily limit
  per token. Leave it unset for maximum safety.
- **Day boundary:** the limit resets at 00:00 UTC by ledger time, so up to twice the limit can move
  across midnight.
- **The hot-key policy only understands `transfer`.** Other spending paths (`approve`, `transfer_from`,
  swaps) need the owner key. That is on purpose: it keeps the policy small and easy to check.
- **Storage rent:** each use extends the lifetime of the entries it touches (the contract, the token's
  limit and the day's spending record) to about 7 days whenever fewer than about 1 day remains. An
  entry left unused longer is archived; since Protocol 23 the next transaction that needs it restores
  it automatically and the fee payer pays the restore. A restored limit is unchanged.
- **One ML-DSA key per account.** Older-format authorization entries do not bind the account
  address into the signed payload, so reusing one key across accounts could let a signature for one
  be replayed on the other. Generate a fresh key for each account (the client always does).
- **Key storage is out of scope.** The CLI and the web page keep keys in memory for one run and
  then discard them. A real wallet would keep the 32-byte ML-DSA seed in secure storage.
- **Interoperability:** the ML-DSA test vector in `contracts/account/src/test.rs` and
  `js/test/vector.test.js` proves that `@noble/post-quantum` in the browser and the RustCrypto
  `ml-dsa` crate (the one the Soroban host uses) produce identical signatures, and the host accepts them.

What is mocked: nothing in the flow. All funds are friendbot testnet XLM, and the token is the
native XLM Stellar Asset Contract.

## Repository layout

```
contracts/account/src/lib.rs   the smart account (__check_auth, owner functions, hot-key policy)
contracts/account/src/test.rs  24 tests: happy paths, every refusal, rotation, cross-implementation vector
js/bellwether.js               client: keys, signers, deploy, simulate-sign-resimulate-submit
js/demo.js                     the testnet story, shared by the CLI and the web page
js/cli.js                      npm run demo
web/                           try-it page (GitHub Pages)
evidence/testnet-run.json      the recorded testnet run above
```

## Licence

MIT, see [LICENSE](LICENSE).
