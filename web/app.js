import { runDemo } from '../js/demo.js';

const out = document.getElementById('log');
const btn = document.getElementById('run');

function log(text) {
  for (const line of String(text).split('\n')) {
    const row = document.createElement('div');
    row.className = line.trim().startsWith('no') ? 'no' : line.trim().startsWith('ok') ? 'ok' : '';
    for (const part of line.split(/(https:\/\/\S+)/)) {
      if (part.startsWith('https://')) {
        const a = document.createElement('a');
        a.href = part;
        a.target = '_blank';
        a.rel = 'noopener';
        a.textContent = part;
        row.append(a);
      } else row.append(part);
    }
    out.append(row);
  }
  out.scrollTop = out.scrollHeight;
}

btn.addEventListener('click', async () => {
  btn.disabled = true;
  out.textContent = '';
  try {
    const wasm = new Uint8Array(await (await fetch('bellwether_account.wasm')).arrayBuffer());
    const ev = await runDemo(wasm, log);
    log(`\ndone in ${Math.round((Date.parse(ev.finishedAt) - Date.parse(ev.startedAt)) / 1000)} s. Every key above lived only in this tab.`);
  } catch (e) {
    log(`error: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
});
