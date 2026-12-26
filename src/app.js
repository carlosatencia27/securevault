import { createVault, checkFormat, openVault, saveEntries } from './crypto.js';
import { audit, generatePassword, timesLeaked } from './passwords.js';
import { hasV1, readV1, removeV1 } from './v1.js';

const STORE = 'securevault:v2';
const IDLE_MS = 5 * 60_000;
const CLIPBOARD_MS = 30_000;
const $ = (id) => document.getElementById(id);

/** null mientras está bloqueada. Lo único descifrado vive aquí y desaparece al bloquear. */
let session = null;
let notes = new Map();
let idleTimer, clipboardTimer;

const say = (text) => { $('status').textContent = text; };
const stored = () => { const raw = localStorage.getItem(STORE); return raw ? JSON.parse(raw) : null; };
const persist = (file) => localStorage.setItem(STORE, JSON.stringify(file));

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props); // siempre propiedades o texto, nunca HTML
  node.append(...children);
  return node;
}

function download(name, content) {
  const link = el('a', { href: URL.createObjectURL(new Blob([content])), download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

/** Ejecuta una acción mostrando su error y evitando dobles clics. */
async function run(form, action) {
  const buttons = [...form.querySelectorAll('button')];
  buttons.forEach((b) => { b.disabled = true; });
  try { say(''); await action(); } catch (error) { say(error.message); } finally { buttons.forEach((b) => { b.disabled = false; }); }
}

function showGate() {
  const file = stored();
  for (const id of ['vault', 'session']) $(id).hidden = true;
  $('create').hidden = Boolean(file);
  $('unlock').hidden = !file;
  $('v1').hidden = !hasV1(localStorage);
  $('needsFile').hidden = !file?.keyFile;
}

function lock(message = '') {
  session = null;
  notes = new Map();
  clearTimeout(idleTimer);
  document.querySelectorAll('dialog[open]').forEach((d) => d.close('cancel'));
  document.querySelectorAll('form').forEach((f) => f.reset());
  $('entries').replaceChildren();
  $('search').value = '';
  showGate();
  say(message);
}

function touch() {
  if (!session) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => lock('La bóveda se bloqueó tras 5 minutos sin uso.'), IDLE_MS);
}

function enter(opened) {
  session = opened;
  for (const id of ['create', 'unlock']) { $(id).hidden = true; $(id).reset(); }
  for (const id of ['vault', 'session']) $(id).hidden = false;
  render();
  touch();
}

async function update(entries) {
  const file = await saveEntries(session, entries);
  persist(file);
  session = { ...session, file, entries };
  notes = new Map();
  render();
}

async function copy(text) {
  await navigator.clipboard.writeText(text);
  say('Contraseña copiada. Se borrará del portapapeles en 30 segundos.');
  clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(() => navigator.clipboard.writeText('').then(() => say(''), () => say('No pude borrar el portapapeles: copia cualquier otro texto.')), CLIPBOARD_MS);
}

function render() {
  const query = $('search').value.trim().toLowerCase();
  const shown = session.entries.filter((e) => `${e.site} ${e.user}`.toLowerCase().includes(query));
  $('empty').hidden = session.entries.length > 0;
  $('entries').replaceChildren(...shown.map((entry) => {
    const button = (textContent, onclick) => el('button', { textContent, onclick, ariaLabel: `${textContent} ${entry.site}` });
    const note = notes.get(entry.id);
    return el('li', {},
      el('div', {}, el('strong', { textContent: entry.site }), el('span', { className: 'soft', textContent: entry.user }), ...(note ? [el('div', { className: 'warn', textContent: note })] : [])),
      el('div', { className: 'row' },
        button('Copiar', () => copy(entry.password).catch(() => say('El navegador no permitió copiar.'))),
        button('Editar', () => edit(entry)),
        button('Borrar', () => { if (confirm(`¿Borrar la contraseña de ${entry.site}?`)) update(session.entries.filter((e) => e.id !== entry.id)); })));
  }));
}

function ask(dialog) {
  dialog.returnValue = 'cancel';
  dialog.showModal();
  return new Promise((done) => dialog.addEventListener('close', () => {
    const form = dialog.querySelector('form');
    const data = Object.fromEntries(new FormData(form));
    form.reset();
    done(dialog.returnValue === 'save' ? data : null);
  }, { once: true }));
}

async function edit(entry = null) {
  const form = $('editor').querySelector('form');
  $('hint').textContent = '';
  for (const field of ['site', 'user', 'password']) form.elements[field].value = entry?.[field] ?? '';
  const data = await ask($('editor'));
  if (!data || !session) return;
  const saved = { id: entry?.id ?? crypto.randomUUID(), site: data.site.trim(), user: data.user.trim(), password: data.password };
  await update(entry ? session.entries.map((e) => (e.id === entry.id ? saved : e)) : [...session.entries, saved]);
}

$('create').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.target;
  run(form, async () => {
    const { password, again, useFile, old } = Object.fromEntries(new FormData(form));
    if (password !== again) throw new Error('Las dos claves no coinciden.');
    const entries = old ? await readV1(localStorage, old) : [];
    const keyFile = useFile ? crypto.getRandomValues(new Uint8Array(64)) : null;
    const opened = await createVault(password, { keyFile, entries });
    if (keyFile) download('securevault.key', keyFile);
    persist(opened.file);
    enter(opened);
    if (old && confirm(`Se trajeron ${entries.length} contraseñas. ¿Borrar la bóveda anterior de este navegador? Su cifrado no era seguro.`)) removeV1(localStorage);
  });
});

$('unlock').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.target;
  run(form, async () => {
    const chosen = form.elements.keyFile.files[0];
    enter(await openVault(stored(), form.elements.password.value, chosen ? new Uint8Array(await chosen.arrayBuffer()) : null));
  });
});

$('import').addEventListener('click', () => $('importFile').click());
$('importFile').addEventListener('change', () => run($('create'), async () => {
  const text = await $('importFile').files[0].text();
  $('importFile').value = '';
  let file;
  try { file = JSON.parse(text); } catch { file = null; }
  persist(checkFormat(file));
  showGate();
  say('Copia cargada. Escribe su clave maestra para abrirla.');
}));

$('change').addEventListener('click', async () => {
  if (session.file.keyFile) return say('Las bóvedas con archivo llave todavía no permiten cambiar la clave.');
  const data = await ask($('rekey'));
  if (!data || !session) return;
  say('Cifrando de nuevo...');
  try {
    await openVault(session.file, data.current); // confirma que quien pide el cambio conoce la clave actual
    const opened = await createVault(data.password, { entries: session.entries });
    persist(opened.file);
    enter(opened);
    say('Clave maestra cambiada.');
  } catch (error) { say(error.message); }
});

$('review').addEventListener('click', () => {
  const { weak, repeated } = audit(session.entries);
  notes = new Map(weak.map((id) => [id, 'Es corta o muy simple']));
  for (const id of repeated.flat()) notes.set(id, [notes.get(id), 'Se repite en otro sitio'].filter(Boolean).join('. '));
  render();
  say(notes.size ? `${notes.size} por mejorar.` : 'No encontré contraseñas cortas ni repetidas.');
});

$('generate').addEventListener('click', () => { $('editor').querySelector('form').elements.password.value = generatePassword(); $('hint').textContent = ''; });
$('leaked').addEventListener('click', async () => {
  const { value } = $('editor').querySelector('form').elements.password;
  if (!value) return;
  $('hint').textContent = 'Consultando...';
  try {
    const times = await timesLeaked(value);
    $('hint').textContent = times ? `Apareció ${times.toLocaleString('es-CO')} veces en filtraciones. Usa otra.` : 'No aparece en las filtraciones conocidas.';
  } catch { $('hint').textContent = 'No se pudo consultar Have I Been Pwned. Inténtalo más tarde.'; }
});

$('export').addEventListener('click', () => { download('mi-boveda.vault', JSON.stringify(session.file)); say('Copia guardada, cifrada con tu clave maestra.'); });
$('lock').addEventListener('click', () => lock());
$('add').addEventListener('click', () => edit());
$('search').addEventListener('input', render);
for (const type of ['pointerdown', 'keydown']) document.addEventListener(type, touch);
window.addEventListener('storage', (e) => { if (e.key === STORE && session) lock('La bóveda cambió en otra pestaña. Ábrela de nuevo.'); });

showGate();
