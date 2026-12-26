import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';
import { makeV1 } from '../fixtures/make-v1.mjs';

const PASSWORD = 'una clave maestra larga';
const status = (page) => page.locator('#status');

async function create(page, { password = PASSWORD } = {}) {
  await page.goto('/');
  await page.locator('#create [name=password]').fill(password);
  await page.locator('#create [name=again]').fill(password);
  await page.getByRole('button', { name: 'Crear bóveda' }).click();
  await expect(page.locator('#vault')).toBeVisible();
}
async function add(page, site, user, password) {
  await page.getByRole('button', { name: 'Agregar', exact: true }).click();
  await page.locator('#editor [name=site]').fill(site);
  await page.locator('#editor [name=user]').fill(user);
  await page.locator('#editor [name=password]').fill(password);
  await page.locator('#editor').getByRole('button', { name: 'Guardar' }).click();
  await expect(page.locator('#entries')).toContainText(site);
}
const unlock = async (page, password) => { await page.locator('#unlock [name=password]').fill(password); await page.getByRole('button', { name: 'Abrir', exact: true }).click(); };

test('crear, guardar, bloquear y volver a abrir', async ({ page }) => {
  await create(page);
  await add(page, 'correo.example', 'ana', 'Secreto-muy-largo-1');
  const raw = await page.evaluate(() => JSON.stringify(localStorage));
  for (const text of ['correo.example', 'ana"', 'Secreto']) expect(raw).not.toContain(text);
  await page.reload();
  await unlock(page, 'otra clave maestra');
  await expect(status(page)).toContainText('No se pudo abrir');
  await unlock(page, PASSWORD);
  await page.getByRole('button', { name: 'Copiar correo.example' }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('Secreto-muy-largo-1');
});

test('se bloquea sola a los 5 minutos y limpia la pantalla', async ({ page }) => {
  await page.clock.install();
  await create(page);
  await add(page, 'correo.example', 'ana', 'Secreto-muy-largo-1');
  await page.clock.fastForward('05:01');
  await expect(page.locator('#unlock')).toBeVisible();
  await expect(page.locator('body')).not.toContainText('correo.example');
});

test('un sitio con HTML se muestra como texto', async ({ page }) => {
  let ran = false;
  page.on('dialog', (d) => { ran = true; d.dismiss(); });
  await create(page);
  await add(page, '<img src=x onerror=alert(1)>', 'x', 'Secreto-muy-largo-1');
  expect(await page.locator('#entries img').count()).toBe(0);
  expect(ran).toBe(false);
});

test('la revisión señala contraseñas cortas y repetidas', async ({ page }) => {
  await create(page);
  await add(page, 'banco.example', 'ana', 'q7#Vm2!pZx9$Lk4&');
  await add(page, 'correo.example', 'ana@correo.example', 'Repetida-larga-77');
  await add(page, 'foro.example', 'ana', 'Repetida-larga-77');
  await add(page, 'tienda.example', 'ana', 'corta1');
  await page.getByRole('button', { name: 'Revisar contraseñas' }).click();
  await expect(status(page)).toHaveText('3 por mejorar.');
  await page.screenshot({ path: 'docs/boveda.png' });
});

test('el archivo llave es obligatorio cuando se activa', async ({ page }) => {
  await page.goto('/');
  await page.locator('#create [name=password]').fill(PASSWORD);
  await page.locator('#create [name=again]').fill(PASSWORD);
  await page.locator('#create [name=useFile]').check();
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Crear bóveda' }).click()]);
  const key = readFileSync(await download.path());
  expect(key.length).toBe(64);
  await page.getByRole('button', { name: 'Bloquear' }).click();
  await unlock(page, PASSWORD);
  await expect(status(page)).toContainText('archivo llave');
  await page.locator('#unlock [name=keyFile]').setInputFiles({ name: 'securevault.key', mimeType: 'application/octet-stream', buffer: key });
  await unlock(page, PASSWORD);
  await expect(page.locator('#vault')).toBeVisible();
});

test('la copia abre en otro navegador, y cambiar la clave invalida la anterior', async ({ page, browser }) => {
  await create(page);
  await add(page, 'correo.example', 'ana', 'Secreto-muy-largo-1');
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Guardar copia' }).click()]);
  const other = await (await browser.newContext()).newPage();
  await other.goto('/');
  await other.locator('#importFile').setInputFiles({ name: 'mi-boveda.vault', mimeType: 'application/json', buffer: readFileSync(await download.path()) });
  await unlock(other, PASSWORD);
  await expect(other.locator('#entries')).toContainText('correo.example');

  await page.getByRole('button', { name: 'Cambiar clave' }).click();
  await page.locator('#rekey [name=current]').fill(PASSWORD);
  await page.locator('#rekey [name=password]').fill('otra clave maestra nueva');
  await page.locator('#rekey').getByRole('button', { name: 'Cambiar' }).click();
  await expect(status(page)).toHaveText('Clave maestra cambiada.');
  await page.getByRole('button', { name: 'Bloquear' }).click();
  await unlock(page, PASSWORD);
  await expect(status(page)).toContainText('No se pudo abrir');
  await unlock(page, 'otra clave maestra nueva');
  await expect(page.locator('#entries')).toContainText('correo.example');
});

test('trae los datos de la versión 1 y borra los antiguos si se acepta', async ({ page }) => {
  const old = await makeV1('mi clave anterior', [{ site: 'viejo.example', user: 'ana', password: 'Secreto-inventado-1' }]);
  await page.goto('/');
  await page.evaluate((data) => { for (const [k, v] of Object.entries(data)) localStorage.setItem(k, v); }, old);
  page.on('dialog', (d) => d.accept());
  await page.reload();
  await page.locator('#create [name=old]').fill('mi clave anterior');
  await page.locator('#create [name=password]').fill(PASSWORD);
  await page.locator('#create [name=again]').fill(PASSWORD);
  await page.getByRole('button', { name: 'Crear bóveda' }).click();
  await expect(page.locator('#entries')).toContainText('viejo.example');
  await expect.poll(() => page.evaluate(() => Object.keys(localStorage))).toEqual(['securevault:v2']);
});

test('el servidor local solo entrega la aplicación, con cabeceras estrictas', async ({ request }) => {
  expect((await request.get('/')).headers()['content-security-policy']).toContain("default-src 'none'");
  for (const path of ['/package.json', '/server.js', '/..%2f..%2fpackage.json', '/src/']) expect((await request.get(path)).status(), path).toBe(404);
  expect((await request.get('/', { headers: { host: 'malo.example' } })).status()).toBe(403);
});
