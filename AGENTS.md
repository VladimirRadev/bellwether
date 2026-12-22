# AGENTS.md

Stolen Key is a Soroban smart account that survives a stolen everyday key. The owner key is ML-DSA-65 (Protocol 30, CAP-87).

## Run everything

```sh
npm ci --ignore-scripts && npm test && npm run demo   # Node 22.12+ only
cargo test && npm run build:contract                  # Rust with wasm32v1-none, Stellar CLI 30
npm start                                             # builds the page and prints its local address
```

`npm run demo` uses Stellar testnet and its faucet only. It makes a new account, runs every attack, stops at the first
answer that is not the expected one and writes `evidence/testnet-run.json`. Expect about two minutes.

## Where things are

- Contract: `contracts/account/src/lib.rs` (`__check_auth` and the everyday-key policy `hot_spend`).
- Contract tests: `contracts/account/src/test.rs`. Add a test before changing any rule.
- Client: `js/account.js`. `send` = simulate, sign, simulate again, submit. `attack` = sign and submit even when refused.
- Story and attack list: `js/story.js`, used by `js/cli.js` and `web/app.js`.

## Rules

- **Do not change the contract crate, not even its name:** the page and the demo use the code that is already on the network
  (`contracts/account/bellwether_account.wasm`), and CI checks that the source still builds to exactly that file.
- Testnet only. The only secret keys in the repository are the published ones in `web/prepared.json`. Never commit an owner key.
- Keep `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `npm test` green (CI runs them).
