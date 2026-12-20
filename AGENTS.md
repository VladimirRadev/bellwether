# AGENTS.md

Bellwether is a Soroban smart account whose owner key is ML-DSA-65 (Protocol 30, CAP-87).

## Run everything

```sh
npm ci --ignore-scripts && cargo test && npm run build:contract && npm test && npm run demo
```

`npm run demo` uses Stellar testnet and friendbot only. It deploys a new account, runs every
authorization rule and writes `evidence/testnet-run.json`. Expect about one minute.

## Where things are

- Contract: `contracts/account/src/lib.rs` (`__check_auth` and the hot-key policy `hot_spend`).
- Contract tests: `contracts/account/src/test.rs`. Add a test before changing any rule.
- Client: `js/bellwether.js`. `Client.send` = simulate, sign auth entries, re-simulate, submit.
- The FIPS 204 context `bellwether/v1` appears in `lib.rs` and `js/bellwether.js`; `js/test/vector.test.js` checks they match.

## Rules

- Testnet only; never commit secret keys (all keys are generated at runtime).
- Keep `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `npm test` green (CI runs them).
