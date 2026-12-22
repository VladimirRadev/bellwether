// Which account a visitor gets: a fresh one, else one of the prepared ones, else the recorded run.
import { Client, Keypair, TESTNET, addr, friendbot, xlmContract } from './account.js';
import { LIMIT, XLM, balance } from './story.js';

const within = (ms, promise) => {
  let timer;
  const late = new Promise((_, no) => { timer = setTimeout(no, ms, new Error(`no answer in ${ms / 1000} s`)); });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
};

/** Try each way in order; `{ mode: 'recorded' }` when none of them answers in its time. */
export async function openBest(ways, onFail = () => {}) {
  for (const { mode, open, ms } of ways) {
    try {
      return { mode, session: await within(ms, open()) };
    } catch (e) {
      onFail(mode, e);
    }
  }
  return { mode: 'recorded' };
}

/**
 * One of the accounts in web/prepared.json that nobody has used today. The thief gets a new fee payer
 * from the faucet, or the published one when the faucet is down.
 */
export async function openPrepared(list, { faucet = friendbot, client = (source) => new Client({ source }) } = {}) {
  const own = Keypair.random();
  const funded = await faucet(own.publicKey()).then(() => true, () => false);
  const xlm = xlmContract(TESTNET.passphrase);
  for (const { account, key, payer } of [...list].sort(() => Math.random() - 0.5)) {
    const thief = funded ? own : Keypair.fromSecret(payer);
    const s = { account, xlm, everyday: Keypair.fromSecret(key), thief: thief.publicKey(), thiefClient: client(thief) };
    try {
      const [left, spent] = await Promise.all([balance(s), s.thiefClient.view(account, 'spent_today', addr(xlm))]);
      if (spent === 0n && left >= LIMIT * XLM) return { ...s, left };
    } catch {
      // The keys are public, so a visitor can have emptied this fee payer: take the next account.
    }
  }
  throw new Error('no prepared account is free today');
}
