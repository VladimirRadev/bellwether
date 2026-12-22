import { Keypair, TESTNET } from '../js/account.js';
import { openBest, openPrepared } from '../js/open.js';
import { ATTACKS, LIMIT, XLM, balance, openAccount, replaceKey, take } from '../js/story.js';
import recorded from '../evidence/testnet-run.json';
import prepared from './prepared.json';

const $ = (id) => document.getElementById(id);
const limit = Number(LIMIT);
const txLink = (hash) => `${TESTNET.explorer}/tx/${hash}`;
const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
};
const link = (href, text) => el('a', { href, target: '_blank', rel: 'noopener' }, text);
const xlmText = (stroops) => String(Number(stroops) / Number(XLM));
const recordedOn = new Date(recorded.startedAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

let s; // the open account
let busy = true;
let dead = false; // the owner has replaced the key
let start = 0n;
let taken = 0n;
let lastPayment;

const REASONS = {
  DailyLimitExceeded: () => (taken >= LIMIT * XLM
    ? `This key may take ${limit} XLM a day, and today's ${limit} are gone.`
    : `This key may take ${limit} XLM a day in total.`),
  HotKeyNotAllowed: () => 'This key may only send XLM. Everything else needs the owner key.',
  BadSignature: () => (dead ? 'The owner has replaced this key. It opens nothing now.' : 'The signature does not belong to this account.'),
  SignatureUsed: () => 'That signature was used before. Each one works once.',
};
const reason = (code) => REASONS[code]?.() ?? `Reason: ${code}.`;

for (let i = 0; i < 100; i++) $('coins').append(el('i'));
$('coins').className = 'empty';

function show(left) {
  $('left').textContent = xlmText(left);
  $('taken').textContent = xlmText(taken);
  const gone = 100 - Math.ceil(Number(left) / Number(XLM));
  [...$('coins').children].forEach((c, i) => c.classList.toggle('gone', i >= 100 - gone));
}

function log(text, hash) {
  $('log').append(el('li', {}, `${text} `, link(txLink(hash), `${hash.slice(0, 10)}…`)));
  $('tx-count').textContent = $('log').children.length;
}

function setBusy(on) {
  busy = on;
  document.querySelectorAll('.take, .small, #replace').forEach((b) => b.setAttribute('aria-disabled', on || (b.id === 'replay' && !lastPayment)));
}

function verdict(ok, title, text, hash) {
  $('verdict').replaceChildren(el('div', { className: `stamp ${ok ? 'yes' : 'no'}` }, title), el('p', {}, `${text} `,
    ...(hash ? [link(txLink(hash), ok ? 'See the transaction' : 'See the failed transaction')] : [])));
}

/** Send one attack to the network and show its answer, in the verdict and next to the button (`where`). */
async function attempt(name, send, { amount = 0n, where } = {}) {
  if (busy) return;
  setBusy(true);
  $('verdict').replaceChildren(el('p', {}, 'Signed with the key. Waiting for the network…'));
  if (where) where.textContent = 'Waiting for the network…';
  try {
    const r = await send();
    if (!r.refused) {
      taken += amount;
      lastPayment = r.hash;
      verdict(true, `You took ${xlmText(amount)} XLM`, taken < LIMIT * XLM ? 'It is in your account now.' : 'It is in your account now. Go on, take the rest.', r.hash);
    } else {
      verdict(false, 'Refused by the network', reason(r.refused), r.hash);
      $('coins').classList.remove('held');
      void $('coins').offsetWidth; // restarts the animation
      $('coins').classList.add('held');
      ending();
    }
    if (where) where.replaceChildren(el('span', { className: r.refused ? 'no' : 'yes' }, r.refused ? 'Refused. ' : 'It worked. '), r.refused ? reason(r.refused) : '');
    log(`${name}: ${r.refused ? `refused (${r.refused})` : 'done'}`, r.hash);
    show(await balance(s));
  } catch (e) {
    console.error(e);
    verdict(false, 'No answer', 'The test network did not answer properly, so this try does not count. Please try again.');
    if (where) where.textContent = 'No answer. Try again.';
  } finally {
    setBusy(false);
  }
}

function ending() {
  $('ending-title').textContent = `You had the private key. You got ${xlmText(taken)} of ${xlmText(start)}.`;
  $('ending').hidden = false;
}

const stroops = (text) => {
  const [whole, part = ''] = text.split('.');
  return BigInt(whole) * XLM + BigInt(part.padEnd(7, '0'));
};

$('take5').addEventListener('click', () => attempt(`Take ${limit} XLM`, () => take(s, LIMIT * XLM), { amount: LIMIT * XLM }));
$('takeall').addEventListener('click', () => attempt('Take everything', async () => take(s, await balance(s))));
$('amount-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const amount = stroops($('amount').value);
  if (amount > 0n) attempt(`Take ${xlmText(amount)} XLM`, () => take(s, amount), { amount });
});

const attacks = [...ATTACKS, { id: 'replay', name: 'Send my last payment a second time', run: () => s.thiefClient.replay(lastPayment) }];
for (const a of attacks) {
  const where = el('span');
  const button = el('button', { type: 'button', className: 'small', id: a.id }, a.name);
  button.setAttribute('aria-disabled', 'true');
  button.addEventListener('click', () => {
    if (a.id === 'replay' && !lastPayment) return;
    attempt(a.name, () => a.run(s), { where });
  });
  $('attacks').append(el('li', {}, button, where));
}

$('replace').addEventListener('click', async () => {
  if (busy) return;
  setBusy(true);
  $('replace').textContent = 'Replacing the key…';
  try {
    const r = await replaceKey(s);
    dead = true;
    document.body.classList.add('dead');
    $('key-label').textContent = 'Private key (replaced, dead)';
    log('The owner replaces the everyday key, signed with the post-quantum key', r.hash);
    $('owner-step').replaceChildren('Done, in one transaction. The stolen key opens nothing now. Try it: press "Take 5" again. ', link(txLink(r.hash), 'See the transaction'));
  } catch (e) {
    console.error(e);
    $('replace').textContent = 'No answer from the network. Try again';
  } finally {
    setBusy(false);
  }
});

const copy = (button, source, label) => $(button).addEventListener('click', async () => {
  await navigator.clipboard.writeText($(source).textContent);
  $(button).textContent = 'Copied';
  setTimeout(() => { $(button).textContent = label; }, 2000);
});
copy('copy-key', 'key', 'Copy the key');
copy('copy-command', 'command', 'Copy the command');

function showKey(secret) {
  $('key').replaceChildren(...secret.match(/.{4}/g).map((group) => el('span', {}, group)));
}

// Our own attacks, from the recorded run.
$('recorded-intro').textContent = `One run on ${recordedOn}, on an account like yours. The explorer shows each refused try as a failed transaction. The reason comes from the network's own error report.`;
const cap = (t) => t[0].toUpperCase() + t.slice(1);
for (const r of recorded.steps.filter((x) => x.by === 'thief')) {
  $('recorded').append(el('tr', {}, el('td', {}, cap(r.step)),
    el('td', {}, el('span', { className: r.refused ? 'no' : 'yes' }, r.refused ? `Refused: ${r.refused}` : 'Allowed')),
    el('td', {}, Object.assign(link(r.link, 'See it'), { ariaLabel: `Transaction: ${r.step}` }))));
}

const MODES = {
  fresh: ['Fresh account.', ' Made for you on the Stellar test network just now. Nobody else has used it.'],
  prepared: ['Prepared account.', ` The test network could not make a new account for you, so this is one of ${prepared.length} we made on 22 December 2026. It is real, and other visitors use it too.`],
  recorded: ['Recorded run.', ` The test network gives no account at the moment, so you cannot try it yourself. In our run on ${recordedOn} the thief got ${recorded.stolenXlm} of 100 XLM. Every step is in the table below. `],
};

async function open() {
  const everyday = Keypair.random();
  showKey(everyday.secret());
  const steps = [];
  const slow = setTimeout(() => { $('mode').textContent = 'The test network is slow right now. Still trying to make your account.'; }, 30_000);
  const { mode, session } = await openBest([
    {
      mode: 'fresh', ms: 60_000, open: async () => {
        const wasm = await fetch('account.wasm');
        if (!wasm.ok) throw new Error(`account.wasm ${wasm.status}`);
        return openAccount(new Uint8Array(await wasm.arrayBuffer()), (step, r) => steps.push([step, r.hash]), everyday);
      },
    },
    { mode: 'prepared', ms: 45_000, open: () => openPrepared(prepared) },
  ], (mode, e) => {
    console.error(mode, e);
    $('mode').textContent = 'The test network could not make a new account. Looking for a prepared one.';
  });
  clearTimeout(slow);
  document.body.dataset.mode = mode;
  $('mode').replaceChildren(el('b', {}, MODES[mode][0]), MODES[mode][1]);
  if (mode === 'recorded') {
    $('mode').append(el('button', { type: 'button', className: 'plain', onclick: () => location.reload() }, 'Try again'));
    document.querySelectorAll('.tag, .money, .actions, #verdict').forEach((n) => { n.hidden = true; });
    document.querySelectorAll('[aria-labelledby=more-title], [aria-labelledby=own-title], #transactions').forEach((n) => { n.hidden = true; });
    return;
  }
  s = session;
  if (mode === 'fresh') steps.forEach(([step, hash]) => log(cap(step), hash));
  else {
    showKey(s.everyday.secret());
    $('owner-step').hidden = true;
    $('owner-recorded').hidden = false;
    $('owner-recorded').querySelector('a').href = recorded.steps.find((x) => x.step.startsWith('owner replaces the everyday key')).link;
  }
  $('account').textContent = s.account;
  $('account').href = `${TESTNET.explorer}/contract/${s.account}`;
  start = await balance(s);
  $('coins').className = '';
  show(start);
  $('command').textContent = `npx --yes github:VladimirRadev/stolen-key steal ${s.everyday.secret()} ${s.account} ${xlmText(start)}`;
  setBusy(false);
}
open();
