# Stolen Key

**Here is the private key. Take the money.**

[**Open the page**](https://vladimirradev.github.io/stolen-key/): it makes a Stellar test account with
100 XLM for you and shows you its everyday private key. Press "Take 5" and the money is yours. Press "Take
everything" and the network refuses. No wallet, no install, no sign-up.

![The page after a try to take everything: the key in large type, 95 XLM in the account, 5 taken, refused by the network](docs/refused.png)

**The honest part, first:** the limit is 5 XLM *per day*. A thief who keeps the key can come back tomorrow, until
the owner replaces the key. The owner does that in one transaction, with a different, post-quantum key.
Everything here runs on the Stellar test network with test coins, and nobody has audited it.

## The problem

On a normal Stellar account, one leaked private key is the whole account. Keys leak through phishing pages, stolen
laptops and server logs. We took the last 1,000 accounts that sent a payment on Stellar mainnet before 14:51
UTC on 22 December 2026 (up to ledger 66131930). 860 of them were still open when we looked later that day. **In 855 of those 860, one key
alone can send the money**, everything except the small minimum balance that each account must keep. The rule and the count are in
[one-key-share.mjs](tools/one-key-share.mjs): `node tools/one-key-share.mjs 1000 66131930` repeats it, and it only reads.

There is also a slower reason. A `G…` address *is* an Ed25519 public key, and a large enough quantum computer could work
out the private key from it. No computer can do that today. When one can, every such account is in the same position as
the one on our page: the thief simply has the key.

So the useful question is not only "how do I hide the key?" but "what happens on the day somebody has it?"

## What Stolen Key does

It is a smart account with two keys:

| | Everyday key | Owner key |
|---|---|---|
| Type | Ed25519, the kind every Stellar wallet uses | ML-DSA-65 (NIST FIPS 204), post-quantum |
| May do | Send a token the owner allowed, up to a daily limit | Everything: any payment, any contract call, limits, both keys |
| If it is stolen | The thief gets the daily limit until the owner replaces it | The account is lost, so keep it offline; daily payments do not need it |

The validators enforce this inside the account contract. It does not depend on our page or our server; there is no server.

## Try it

- **In the browser:** [the page](https://vladimirradev.github.io/stolen-key/). Your account is ready in about 20 seconds.
- **From your terminal** (Node 22.12 or newer), with the key and the account that the page shows you. The
  first start takes about a minute, because it downloads the Stellar SDK:
  ```sh
  npx --yes github:VladimirRadev/stolen-key steal <private key> <account> 20
  ```
- **The whole story in one command**, on a new account, about 2 minutes. It needs only Node:
  ```sh
  git clone https://github.com/VladimirRadev/stolen-key && cd stolen-key
  npm ci --ignore-scripts && npm run demo
  ```
- **The page on your computer:** `npm ci --ignore-scripts && npm start`, then open the address it prints.

The page always says which account you get. **Fresh account:** made for you; nobody else has used it. **Prepared account:**
when the test network cannot make a new one, you get one of 40 that we made on 22 December 2026 and that other visitors use too.
**Recorded run:** when neither works, you see our recorded run with links.

## For judges

| Criterion | Where to look |
|---|---|
| Working product (30) | [The page](https://vladimirradev.github.io/stolen-key/), or `npm run demo`: 24 real testnet transactions, 12 of them refused, [all listed here](#what-we-tried) |
| Innovation (25) | [What is new](#what-is-new-here): the account publishes its own key and asks you to rob it |
| Market fit (25) | [In 855 of 860 paying mainnet accounts](#the-problem), one key alone can send the money; [who would use this first](#the-way-to-production) |
| Code quality (20) | [33 contract tests](contracts/account/src/test.rs), 9 of them a thief with real signatures; [21 client tests](js/test); [CI](.github/workflows/ci.yml) rebuilds the contract and checks that it is byte for byte the file we uploaded to the network |

## What we tried

One run on 22 December 2026 against [this account](https://stellar.expert/explorer/testnet/contract/CDVV6R3ARAK4D6HLP55MCA4HMM3VKRBEKNTFOZGDLXWAEWR5L7XCEELJ), with the everyday key in the
thief's hands. Each refusal is a **failed transaction on the ledger**, not a warning from our page. The explorer shows
"Failed"; the reason in the table comes from the error report the network returns with the transaction.

| What the thief did | What the network said | Proof |
|---|---|---|
| Take everything (100 XLM) | **Refused:** `DailyLimitExceeded` | [0b68c18225…](https://stellar.expert/explorer/testnet/tx/0b68c1822514144a6a92e0840a267dfa5b899b334de995c695ad08f1882da31d) |
| Take 1 XLM | Allowed | [d3c9a9690c…](https://stellar.expert/explorer/testnet/tx/d3c9a9690c13ea42a11bd2d3c97112ab321e3df27c5f295c6058ebdd31eefe34) |
| Send the same signed payment again | **Refused:** `SignatureUsed` | [dd72010d73…](https://stellar.expert/explorer/testnet/tx/dd72010d7339f6e240a886ba99f0b32ee879bc1ac4938e055fde9dd50c48f8eb) |
| Take 1 XLM more (2 of 5 today) | Allowed | [dc558a0f25…](https://stellar.expert/explorer/testnet/tx/dc558a0f251f65e5b0d567140db84d518fa80d40f8c12d05e7dabc17a50aad41) |
| Take 1 XLM more (3 of 5 today) | Allowed | [7255370806…](https://stellar.expert/explorer/testnet/tx/7255370806e6000ec268dc59cb14051da97c6be595b85ce834be9068efe76355) |
| Take 1 XLM more (4 of 5 today) | Allowed | [6ce4efde08…](https://stellar.expert/explorer/testnet/tx/6ce4efde08b380b037f3a7c74a5c617ca118e0f353fe47c1daeba2fe82f77bf2) |
| Take 1 XLM more (5 of 5 today) | Allowed | [10353d6c3b…](https://stellar.expert/explorer/testnet/tx/10353d6c3b867defcba7ef33d10cb07120cab0b0576440e5af89eefabf0add80) |
| Take 1 XLM more (6 of 5) | **Refused:** `DailyLimitExceeded` | [68ec46da21…](https://stellar.expert/explorer/testnet/tx/68ec46da212e716b5d9d04fcf6e68f97f564e6867fc079bbde960dc8353eac8c) |
| Take the smallest amount there is (0.0000001 XLM) | **Refused:** `DailyLimitExceeded` | [dcd465d56e…](https://stellar.expert/explorer/testnet/tx/dcd465d56ec7ba560b5b206cb1059558ea70dd18cb69fb718043060012a33160) |
| Send away another token the account holds (1 GOLD) | **Refused:** `HotKeyNotAllowed` | [b526cdb581…](https://stellar.expert/explorer/testnet/tx/b526cdb58126e9c46555466ff05ec9afab2129e16c82b037dbd9f71430eae871) |
| Raise the daily limit to 1,000 XLM | **Refused:** `HotKeyNotAllowed` | [b5e1f0cc3d…](https://stellar.expert/explorer/testnet/tx/b5e1f0cc3de8afd675c1f0eb6249d398b7bf0602e5f419d6c2b19e50c14407df) |
| Put my own everyday key in | **Refused:** `HotKeyNotAllowed` | [5056d21105…](https://stellar.expert/explorer/testnet/tx/5056d21105e01df65fac0fe81d98fbcac2cdb0ca5fc2638e80393ef42b0427bd) |
| Make myself the owner | **Refused:** `HotKeyNotAllowed` | [3ec9ba459b…](https://stellar.expert/explorer/testnet/tx/3ec9ba459bed246c3790347c8fa16c2fa48c385a83be6b443df9dce53e21a7a3) |
| Allow myself to collect the money later | **Refused:** `HotKeyNotAllowed` | [73f980a5de…](https://stellar.expert/explorer/testnet/tx/73f980a5def61f57f21bf804f4c540ca348ee1dbdd520589ae833ec1be0ac573) |
| Fake the owner's signature and take 50 XLM | **Refused:** `BadSignature` | [bcdf44368b…](https://stellar.expert/explorer/testnet/tx/bcdf44368b58c4a81974b7d9463acbc061f95ace12a92b4ce3694fcbf83310fd) |
| Take 1 XLM with the stolen key | **Refused:** `BadSignature` | [391062346e…](https://stellar.expert/explorer/testnet/tx/391062346e02784e0a6372e825b4f1e9d3a61110d6409bff1cddac8df216763d) |
| Take 1 XLM with the old owner key | **Refused:** `BadSignature` | [f75d97925e…](https://stellar.expert/explorer/testnet/tx/f75d97925efb4b89780e93ff1e38f35b0a4aad93c196841a4e856405899ad472) |

`DailyLimitExceeded` = over the daily limit. `HotKeyNotAllowed` = this key may only send a token the owner allowed.
`BadSignature` = the signature does not belong to the account. `SignatureUsed` = each signature works once.

The thief got **5 of 100 XLM**. The owner's side of the same run:

| What the owner did | Proof | CPU instructions | Fee |
|---|---|---:|---:|
| Created the account with both keys | [4ed45f1d8f…](https://stellar.expert/explorer/testnet/tx/4ed45f1d8f721d475fd5b2c19d2064f315aa63b2851e7a12ff5a5816b5bbbf84) | 1,117,706 | 55.3670 XLM |
| Put 100 XLM in | [620bba7787…](https://stellar.expert/explorer/testnet/tx/620bba7787579bec931d435a8573f0e17f8040641c3da993a00c2690a8beff40) | 245,621 | 24.5622 XLM |
| Put 100 GOLD in, a second token without a limit | [595f3a4cdc…](https://stellar.expert/explorer/testnet/tx/595f3a4cdc457eb70e63c818b93d5e826bfa8e1a93471499a78fe44f260b6971) | 255,278 | 24.5621 XLM |
| Allowed the everyday key 5 XLM a day | [7fed0ece83…](https://stellar.expert/explorer/testnet/tx/7fed0ece83da50a67d38d42971d02405299904815483878134e1a4bb8f8ef956) | 3,939,808 | 3.6913 XLM |
| Replaced the stolen key | [6622d3aef2…](https://stellar.expert/explorer/testnet/tx/6622d3aef23d599b5bb3ca83d543e7f5286038d324edd4f0e8eaba3eaaca213d) | 3,914,179 | 0.0070 XLM |
| Paid 20 XLM, no limit | [883f406e1e…](https://stellar.expert/explorer/testnet/tx/883f406e1e43203d3c4fa9b8dc379d28c4cd1ef3f8f32f55a9cc7ef1ddbf48ba) | 3,626,690 | 0.0072 XLM |
| Replaced the owner key as well | [aac565061d…](https://stellar.expert/explorer/testnet/tx/aac565061d2d4859adbdb2829b4e9f7d15c144006815bc8ec6c4a9cbfa5f6bb0) | 7,240,400 | 0.0094 XLM |

The first four fees are mostly storage rent. The test network was over its storage target that day, so its rent was several hundred
times higher than two days earlier, when creating an account cost 0.16 XLM and a payment with the owner key 0.0018 XLM. If the rent
keeps rising, a new account can cost more than one transaction may pay. Then `npm run demo` says so, and the page uses a prepared account.

Attacks that need two days or a contract of the thief are in the contract tests, with real signatures: many payments
in one transaction, a payment hidden below another contract call, a payment that is undone and repeated, a payment signed
before the key was replaced and sent after, and the change of day.

## Attack it with your own code

[`examples/own-code.mjs`](examples/own-code.mjs) uses nothing of ours, only the official Stellar SDK. The
account's address works in any contract call. When a call needs its permission, sign the 32-byte Soroban authorization
payload with the everyday key and pass this as the signature:

```
Vec[ Symbol("Hot"), Bytes(<64-byte Ed25519 signature>) ]
```

The owner's form is `Vec[ Symbol("Pq"), Bytes(<3309-byte ML-DSA-65 signature>) ]`. If you get more than 5 XLM in one UTC day
out of an account, please open an issue.

## How the contract decides

Any contract that asks for this account's permission (`require_auth`) makes the network run the account's own
`__check_auth` ([lib.rs](contracts/account/src/lib.rs), 280 lines). It accepts:

- **An owner signature.** The ML-DSA-65 check is a function of the network itself since Protocol 30 (CAP-87, November 2026).
- **An everyday signature**, only when every authorized call is a `transfer` from this account of a token that has a limit, and
  only while today's total stays within that limit. Every payment counts, including several in one transaction. `approve`,
  other tokens, other contracts and the account's own settings are refused.

Because it is a real account and not a vault with its own payment function, existing tokens and contracts accept it unchanged.

Owner functions: `set_daily_limit(token, amount)`, `set_hot_key(key or none)`, and `rotate_pq_key(new_key, proof)`, where
the new owner key must sign the account's address first, so that a mistyped key cannot lock the account. The code calls the
everyday key the "hot key".

The contract keeps its old internal name, `bellwether`, because the code already uploaded to the network was not changed
(SHA-256 `8bebfe234ffc6b552315bf071b7452c20cdb68ba3435dd80368c77b20b2700a0`).

## What is new here

More than 60 public entries of this hackathon use the same new signature function. On 22 December we read their READMEs. Some of
them also cap an everyday key, so the cap alone is not new. We did not find these three things in any of them:

1. **The account hands you its key.** You do not press a button named "simulate attack". You hold the real key, and
   you can leave our page and use your own tools.
2. **Each refusal is on the ledger.** Wallet software normally stops a bad transaction before it is sent. We send it anyway, so
   the validators say no and anybody can look it up.
3. **The story ends.** The owner replaces the key in front of you, and the key you copied stops working.

## What it does not do

- **It does not stop the first 5 XLM of each day.** The day changes at 00:00 UTC, so around midnight a thief can take
  two days' worth within minutes. Test: `thief_gets_the_limit_again_on_the_next_utc_day`.
- **It does not notice the theft.** The owner has to see it and replace the key. Each payment with the everyday key emits a
  `HotSpend` event that a watcher can follow; we have not built a watcher.
- **A skilled thief can try to delay the replacement.** Every signature carries a one-time number, and these numbers belong to the
  account, not to the key. A thief who sees the owner's transaction before the network applies it can use up its number with a
  tiny payment, and the owner has to send again. He must win that race every time, he never gets more than the daily limit, and
  the owner can send several replacements at once. Test: `thief_can_delay_the_owner_by_using_the_same_nonce_first`.
- **A thief can use up the day's limit**, and then the owner has to pay with the owner key until the next day.
- **It does not protect the owner key.** Whoever has that one has the account.
- **The everyday key is not post-quantum.** That is the trade: it is small, cheap and known to every wallet, and its loss is capped.
- **One owner key per account.** Do not reuse an owner key for a second account: with an older form of the authorization, one
  signature could count for both. Our client makes a new key for each account.
- **On the page, both keys live in your browser tab.** That is fine for a test account and wrong for a real one.
- **Not audited, test network only.**
- **Accounts sleep.** Stellar archives contract data that nobody touches. Each use renews the account's entries to about 7 days
  when less than 1 day is left; restoring an archived account costs a fee.

Nothing in the flow is mocked. The coins come from the test network's public faucet.

## The way to production

1. **First users:** anyone who has to keep a payment key on a machine: a shop that sends refunds, a team that runs payouts,
   a bot that pays for services. Today the usual protection is to keep little money in that account.
2. **Wallet support.** The everyday key is an ordinary Ed25519 key, so a wallet needs only the signature form above. The owner
   key is a 32-byte seed that can stay offline.
3. **A watcher** that reads `HotSpend` events and tells the owner about an unusual payment.
4. **An audit** of the contract, then mainnet. The contract has no administrator and no upgrade function, so nobody, including us,
   can change an account that is already in use.

## Tests and layout

```sh
npm test                 # 21 client tests
cargo test               # 33 contract tests
npm run build:contract   # needs Stellar CLI 30; also checks that the build equals the shipped wasm
```

```
contracts/account/            the account contract, its tests and the wasm that runs on the network
js/account.js                 client: keys, signatures, deploy, attack, replay
js/story.js                   the story and the attack list, shared by the page and the terminal
js/open.js                    fresh account, prepared account or recorded run
js/cli.js                     demo and steal commands
web/                          the page; prepared.json holds the published keys of the prepared accounts
examples/own-code.mjs         an attack with only the official SDK
tools/                        page build, prepared accounts, the one-key count on mainnet
evidence/testnet-run.json     the recorded run
```

`web/prepared.json` contains private keys on purpose. They are everyday keys and fee payers of test accounts, published so that
you can use them. The owner keys of those accounts are not in this repository.

Built for Stellar Hacks: Full Orbit, December 2026. The project was first submitted as "Bellwether". MIT licence, see
[LICENSE](LICENSE). The page uses the JetBrains Mono font ([OFL 1.1](web/fonts/OFL.txt)).
