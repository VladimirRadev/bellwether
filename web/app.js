import { Keypair, TESTNET } from '../js/account.js';
import { openBest, openPrepared } from '../js/open.js';
import { ATTACKS, LIMIT, XLM, balance, openAccount, replaceKey, stroops, take } from '../js/story.js';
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
let left = 0n;
let taken = 0n;
let lastPayment;

const SHORT = {
  DailyLimitExceeded: 'over the daily limit',
  HotKeyNotAllowed: 'this key may only send XLM',
  BadSignature: 'wrong signature',
  SignatureUsed: 'this signature was already used',
};
function reason(code, attack) {
  if (code === 'BadSignature') return dead && attack !== 'forge' ? 'The owner has replaced this key. It opens nothing now.' : 'The signature does not belong to this account.';
  if (code === 'HotKeyNotAllowed') return 'This key may only send XLM. Everything else needs the owner key.';
  if (code === 'SignatureUsed') return 'That signature was used before. Each one works once.';
  if (code !== 'DailyLimitExceeded') return `Reason: ${code}.`;
  const limitText = taken >= LIMIT * XLM ? `This key may take ${limit} XLM a day, and today's ${limit} are gone.` : `This key may take ${limit} XLM a day in total.`;
  return attack === 'replay' ? `${limitText} With money left for today it is refused too, because a signature works only once.` : limitText;
}

for (let i = 0; i < 100; i++) $('coins').append(el('i'));
$('coins').className = 'empty';

function show() {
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
async function attempt(name, send, { amount = 0n, where, attack } = {}) {
  if (busy) return;
  if (amount > left) {
    where.textContent = `There are only ${xlmText(left)} XLM left.`;
    return;
  }
  setBusy(true);
  $('verdict').replaceChildren(el('p', {}, 'Signed with the key. Waiting for the network…'));
  if (where) where.textContent = 'Waiting for the network…';
  try {
    const r = await send();
    if (!r.refused) {
      taken += amount;
      left -= amount;
      lastPayment = r.hash;
      verdict(true, `You took ${xlmText(amount)} XLM`, `It is in your account now.${taken < LIMIT * XLM ? '' : ' Go on, take the rest.'}`, r.hash);
    } else {
      verdict(false, 'Refused by the network', reason(r.refused, attack), r.hash);
      $('coins').classList.remove('held');
      void $('coins').offsetWidth; // restarts the animation
      $('coins').classList.add('held');
      $('ending').hidden = false;
    }
    if (where) where.replaceChildren(el('span', { className: r.refused ? 'no' : 'yes' }, r.refused ? 'Refused. ' : 'It worked. '), r.refused ? reason(r.refused, attack) : '');
    log(`${name}: ${r.refused ? `refused, ${SHORT[r.refused] ?? r.refused}` : 'done'}`, r.hash);
    left = await balance(s).catch(() => left); // another visitor may use the same prepared account
    show();
    $('ending-title').textContent = `You had the private key. You got ${xlmText(taken)} of ${xlmText(start)}.`;
  } catch (e) {
    console.error(e);
    verdict(false, 'No answer', 'The test network did not answer properly. Please try again.');
    if (where) where.textContent = 'No answer. Try again.';
  } finally {
    setBusy(false);
  }
}

$('take5').addEventListener('click', () => attempt(`Take ${limit} XLM`, () => take(s, LIMIT * XLM), { amount: LIMIT * XLM, where: el('span') }));
$('takeall').addEventListener('click', () => attempt('Take everything', () => take(s, left)));
$('amount-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const amount = stroops($('amount').value.replace(',', '.'));
  if (amount > 0n) attempt(`Take ${xlmText(amount)} XLM`, () => take(s, amount), { amount, where: $('amount-result') });
});

const attacks = [...ATTACKS, { id: 'replay', name: 'Send my last payment a second time', run: () => s.thiefClient.replay(lastPayment) }];
for (const a of attacks) {
  const where = el('span');
  const button = el('button', { type: 'button', className: 'small', id: a.id }, a.name);
  button.setAttribute('aria-disabled', 'true');
  button.addEventListener('click', () => {
    if (a.id === 'replay' && !lastPayment) return;
    attempt(a.name, () => a.run(s), { where, attack: a.id });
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
    $('opens').textContent = 'Opened account';
    log('The owner replaces the everyday key, signed with the post-quantum key', r.hash);
    $('owner-step').replaceChildren('Done, in one transaction. The stolen key opens nothing now. Try it: press "Take 5" again. ', link(txLink(r.hash), 'See the transaction'));
    $('headline').textContent = `This key is dead. ${xlmText(left)} XLM are safe.`;
    $('mode').textContent = 'The owner replaced it in one transaction. Try the old key again, or start over.';
    $('rule').hidden = true;
    $('again').hidden = false;
    $('verdict').replaceChildren();
    $('headline').focus({ preventScroll: true });
    $('headline').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  } catch (e) {
    console.error(e);
    $('replace').textContent = 'No answer from the network. Try again';
  } finally {
    setBusy(false);
  }
});

$('again').addEventListener('click', () => location.reload());

const copy = (button, source, label) => $(button).addEventListener('click', async () => {
  await navigator.clipboard.writeText($(source).textContent);
  $(button).textContent = 'Copied';
  setTimeout(() => { $(button).textContent = label; }, 2000);
});
copy('copy-key', 'key', 'Copy the key');
copy('copy-command', 'command', 'Copy the command');

function showKey(secret) {
  $('key').replaceChildren(...secret.match(/.{4}/g).flatMap((group) => [el('span', {}, group), el('wbr')]));
}

// Our own attacks, from the recorded run.
$('recorded-intro').textContent = `One run on ${recordedOn}, on an account like yours. The explorer shows each refused try as a failed transaction. The reason comes from the network's own error report.`;
const cap = (t) => t[0].toUpperCase() + t.slice(1);
for (const r of recorded.steps.filter((x) => x.by === 'thief')) {
  $('recorded').append(el('tr', {}, el('td', {}, cap(r.step)),
    el('td', {}, el('span', { className: r.refused ? 'no' : 'yes' }, r.refused ? `Refused: ${SHORT[r.refused]}. ` : 'Allowed. '),
      Object.assign(link(r.link, 'See it'), { ariaLabel: `See the transaction: ${r.step}` }))));
}

const MODES = {
  fresh: ['Fresh account.', ' Made for you on the Stellar test network just now. Nobody else has used it.'],
  prepared: ['Prepared account.', ` The test network could not make a new account for you, so this is one of ${prepared.length} we made on 22 December 2026. It is real, and other visitors use it too.`],
  recorded: ['Recorded run.', ` The test network gives no account at the moment, so you cannot try it yourself. In our run on ${recordedOn} the thief got ${recorded.stolenXlm} of 100 XLM, and could take 5 more each day until the owner replaced the key. Every step is in the table below. `],
};

async function open() {
  const everyday = Keypair.random();
  showKey(everyday.secret());
  const steps = [];
  const slow = setTimeout(() => { $('mode').textContent = 'The test network is slow right now. Still trying to make your account.'; }, 25_000);
  const { mode, session } = await openBest([
    {
      mode: 'fresh', ms: 40_000, open: async () => {
        const wasm = await fetch('account.wasm');
        if (!wasm.ok) throw new Error(`account.wasm ${wasm.status}`);
        return openAccount(new Uint8Array(await wasm.arrayBuffer()), (step, r) => {
          steps.push([step, r.hash]);
          const done = { create: 0, put: 1, owner: 2 }[step.split(' ')[0]];
          $('progress').children[done]?.classList.add('done');
        }, everyday);
      },
    },
    { mode: 'prepared', ms: 45_000, open: () => openPrepared(prepared) },
  ], (mode, e) => {
    console.error(mode, e);
    $('progress').hidden = true;
    $('mode').textContent = 'The test network could not make a new account. Looking for a prepared one.';
  });
  clearTimeout(slow);
  document.body.dataset.mode = mode;
  $('mode').replaceChildren(el('b', {}, MODES[mode][0]), MODES[mode][1]);
  if (mode === 'recorded') {
    $('mode').append(el('button', { type: 'button', className: 'plain', onclick: () => location.reload() }, 'Try again'));
    document.querySelectorAll('.tag, .money, #rule, .actions, #verdict').forEach((n) => { n.hidden = true; });
    document.querySelectorAll('#more, #own, #transactions').forEach((n) => { n.hidden = true; });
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
  start = left = s.left;
  $('coins').className = '';
  show();
  $('command').textContent = `npx --yes github:VladimirRadev/stolen-key steal ${s.everyday.secret()} ${s.account} 20`;
  setBusy(false);
}
open();
