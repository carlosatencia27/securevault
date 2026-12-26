import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createVault } from '../src/crypto.js';
import { hasV1, readV1, removeV1 } from '../src/v1.js';
import { makeV1, memoryStorage } from './fixtures/make-v1.mjs';

const hexToBytes = (hex) => Uint8Array.from(hex.match(/../g), (b) => parseInt(b, 16));
const items = [{ site: 'banco.example', user: 'ana', password: 'secreto-inventado' }];

test('la falla de la v1: el "hash" guardado era la llave de cifrado', async () => {
  const stored = await makeV1('clave que el atacante no conoce', items);
  const { masterKeyHash } = JSON.parse(stored.secure_vault_auth_meta);
  const [{ cipher, iv }] = JSON.parse(stored.secure_vault_data);
  const key = await crypto.subtle.importKey('raw', hexToBytes(masterKeyHash), 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: hexToBytes(iv) }, key, hexToBytes(cipher));
  assert.equal(new TextDecoder().decode(plain), 'secreto-inventado'); // sin clave maestra y sin código MFA
});

test('en la v2, ningún valor guardado sirve como llave', async () => {
  const { file } = await createVault('clave que el atacante no conoce', { entries: items });
  const fromB64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
  const stored = [file.kdf.salt, file.wrapped.iv, file.wrapped.data, file.body.iv, file.body.data].map(fromB64);
  for (const value of stored) {
    for (let start = 0; start + 32 <= value.length; start++) {
      const key = await crypto.subtle.importKey('raw', value.slice(start, start + 32), 'AES-GCM', false, ['decrypt']);
      await assert.rejects(crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(file.body.iv) }, key, fromB64(file.body.data)));
    }
  }
});

test('pasa los datos de la v1 y solo los borra cuando se le pide', async () => {
  const storage = memoryStorage(await makeV1('mi clave anterior', items));
  assert.ok(hasV1(storage));
  await assert.rejects(readV1(storage, 'otra'), /no es la clave/);
  const [entry] = await readV1(storage, 'mi clave anterior');
  assert.deepEqual({ site: entry.site, user: entry.user, password: entry.password }, items[0]);
  assert.ok(hasV1(storage));
  removeV1(storage);
  assert.equal(storage.length, 0);
});
