import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createVault, fromBase64, openVault, saveEntries, toBase64 } from '../src/crypto.js';

const PASSWORD = 'una clave maestra larga';
const entries = [{ id: '1', site: 'correo.example', user: 'ana', password: 'Ñandú-secreto-99' }];
const flip = (text) => { const b = fromBase64(text); b[0] ^= 1; return toBase64(b); };
const made = await createVault(PASSWORD, { entries });
const copy = () => structuredClone(made.file);

test('abre con la clave correcta y conserva el contenido', async () => assert.deepEqual((await openVault(copy(), PASSWORD)).entries, entries));
test('no abre con otra clave', () => assert.rejects(openVault(copy(), 'otra clave maestra larga'), /No se pudo abrir/));
test('nada queda legible: ni contraseñas, ni sitios, ni usuarios', () => {
  const text = JSON.stringify(made.file);
  for (const secret of ['correo.example', 'ana', 'secreto']) assert.ok(!text.includes(secret));
});

test('cualquier cambio en el archivo se detecta', async () => {
  const changes = {
    contenido: (f) => { f.body.data = flip(f.body.data); }, 'iv del contenido': (f) => { f.body.iv = flip(f.body.iv); },
    'llave envuelta': (f) => { f.wrapped.data = flip(f.wrapped.data); }, sal: (f) => { f.kdf.salt = flip(f.kdf.salt); },
    iteraciones: (f) => { f.kdf.iterations += 1; }, 'marca de archivo llave': (f) => { f.keyFile = true; }
  };
  await Promise.all(Object.entries(changes).map(async ([name, change]) => {
    const file = copy(); change(file);
    await assert.rejects(openVault(file, PASSWORD, new Uint8Array([1])), /No se pudo abrir/, name);
  }));
});

test('rechaza archivos con menos iteraciones o con un número abusivo', async () => {
  for (const iterations of [1, 100_000, 1e12, '600000']) {
    const file = copy(); file.kdf.iterations = iterations;
    await assert.rejects(openVault(file, PASSWORD), /no es una bóveda válida/);
  }
  await assert.rejects(openVault({}, PASSWORD), /no es una bóveda válida/);
});

test('el archivo llave es un segundo factor real', async () => {
  const keyFile = crypto.getRandomValues(new Uint8Array(64));
  const { file } = await createVault(PASSWORD, { keyFile, entries });
  assert.deepEqual((await openVault(file, PASSWORD, keyFile)).entries, entries);
  await assert.rejects(openVault(file, PASSWORD), /archivo llave/);
  await assert.rejects(openVault(file, PASSWORD, new Uint8Array(64)), /No se pudo abrir/);
});

test('cada guardado usa un IV nuevo', async () => {
  const a = await saveEntries(made, entries), b = await saveEntries(made, entries);
  assert.notEqual(a.body.iv, b.body.iv);
  assert.notEqual(a.body.data, b.body.data);
  assert.deepEqual((await openVault(a, PASSWORD)).entries, entries);
});

test('la llave en memoria no se puede extraer', () => assert.rejects(crypto.subtle.exportKey('raw', made.dek)));
test('exige una clave maestra larga', () => assert.rejects(createVault('corta'), /al menos 12/));
