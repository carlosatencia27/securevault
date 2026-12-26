import assert from 'node:assert/strict';
import { test } from 'node:test';
import { audit, generatePassword, randomBelow, timesLeaked } from '../src/passwords.js';

test('el generador cumple el largo, usa todos los grupos y no repite', () => {
  const made = Array.from({ length: 500 }, () => generatePassword(16));
  for (const p of made) assert.ok(p.length === 16 && /[a-z]/.test(p) && /[A-Z]/.test(p) && /[2-9]/.test(p) && /[^a-zA-Z0-9]/.test(p) && !/[lIO01]/.test(p));
  assert.equal(new Set(made).size, 500);
});

test('el azar no favorece a ningún valor', () => {
  const counts = new Array(10).fill(0);
  for (let i = 0; i < 100_000; i++) counts[randomBelow(10)]++;
  const chi2 = counts.reduce((sum, c) => sum + (c - 10_000) ** 2 / 10_000, 0);
  assert.ok(chi2 < 40, `chi2 = ${chi2}`); // con 9 grados de libertad, pasar de 40 por azar ocurre menos de 1 vez en 100.000
});

test('la revisión encuentra cortas y repetidas sin devolver contraseñas', () => {
  const report = audit([{ id: 'a', password: 'corta' }, { id: 'b', password: 'Larga-y-variada-1' }, { id: 'c', password: 'Larga-y-variada-1' }, { id: 'd', password: 'aaaaaaaaaaaaaaaa' }]);
  assert.deepEqual(report, { weak: ['a', 'd'], repeated: [['b', 'c']] });
});

test('la consulta de filtraciones solo envía 5 caracteres del hash', async () => {
  const urls = [];
  const fake = (body) => async (url) => { urls.push(url); return { ok: true, text: async () => body }; };
  // SHA-1 de "password": 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
  assert.equal(await timesLeaked('password', fake('0000:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n')), 42);
  assert.equal(await timesLeaked('password', fake('0000:1')), 0);
  assert.deepEqual([...new Set(urls)], ['https://api.pwnedpasswords.com/range/5BAA6']);
  await assert.rejects(timesLeaked('password', async () => ({ ok: false })), /No se pudo consultar/);
});
