#!/usr/bin/env node
// Builds the page into web/dist. With --serve it also serves it on this computer.
import { cp, copyFile, mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

process.chdir(fileURLToPath(new URL('..', import.meta.url)));
await mkdir('web/dist', { recursive: true });
for (const f of ['index.html', 'style.css', 'fonts']) await cp(`web/${f}`, `web/dist/${f}`, { recursive: true });
await copyFile('contracts/account/bellwether_account.wasm', 'web/dist/account.wasm');
await esbuild.build({ entryPoints: ['web/app.js'], outfile: 'web/dist/app.js', bundle: true, format: 'esm', minify: true, logLevel: 'info' });
if (process.argv.includes('--serve')) {
  const ctx = await esbuild.context({});
  const { port } = await ctx.serve({ servedir: 'web/dist', host: '127.0.0.1' });
  console.log(`open http://127.0.0.1:${port}`);
}
