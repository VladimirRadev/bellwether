import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { CONTEXT, pqKeygen } from '../bellwether.js';

const sha = (b) => createHash('sha256').update(b).digest('hex');

// Same vector as noble_js_vector_matches_and_verifies in contracts/account/src/test.rs.
test('noble ML-DSA-65 matches the Rust vector the Soroban host verifies', () => {
  const { publicKey, secretKey } = pqKeygen(new Uint8Array(32).fill(7));
  const sig = ml_dsa65.sign(new Uint8Array(32).fill(1), secretKey, { context: CONTEXT, extraEntropy: false });
  assert.equal(sha(publicKey), 'd3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa');
  assert.equal(sha(sig), '34f68b775cb8e8404c2daa649bcc8e216fd6f381612155acbe1d73a1a6a3f74c');
});

test('context string equals the contract constant', async () => {
  const { readFile } = await import('node:fs/promises');
  const lib = await readFile(new URL('../../contracts/account/src/lib.rs', import.meta.url), 'utf8');
  assert.match(lib, new RegExp(`ML_DSA_CONTEXT: &\\[u8\\] = b"${new TextDecoder().decode(CONTEXT)}"`));
});
