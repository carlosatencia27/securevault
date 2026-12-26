/**
 * Cifrado de la bóveda. Solo Web Crypto, sin dependencias.
 *
 *   clave maestra --PBKDF2--> 256 bits --HKDF (+ archivo llave)--> KEK --abre--> DEK --abre--> contenido
 *
 * La DEK es aleatoria y nunca se guarda sin cifrar. No existe un "hash de la clave" guardado:
 * la clave es correcta si, y solo si, logra abrir la DEK (AES-GCM autentica el resultado).
 */
export const ITERATIONS = 600_000;
export const MIN_PASSWORD = 12;
const MAX_ITERATIONS = 10_000_000;
const AES = { name: 'AES-GCM', length: 256 };

const utf8 = (text) => new TextEncoder().encode(text);
const random = (size) => crypto.getRandomValues(new Uint8Array(size));
export const toBase64 = (bytes) => btoa(Array.from(new Uint8Array(bytes), (b) => String.fromCharCode(b)).join(''));
export const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** La cabecera se autentica: cambiar las iteraciones o la versión en el archivo hace que no abra. */
const header = ({ app, version, kdf, keyFile }) => utf8(JSON.stringify([app, version, kdf.name, kdf.iterations, kdf.salt, keyFile]));

async function deriveKek(password, keyFile, kdf) {
  const salt = fromBase64(kdf.salt);
  const typed = await crypto.subtle.importKey('raw', utf8(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const stretched = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: kdf.iterations }, typed, 256));
  const file = keyFile ? new Uint8Array(await crypto.subtle.digest('SHA-256', keyFile)) : new Uint8Array();
  const material = await crypto.subtle.importKey('raw', new Uint8Array([...stretched, ...file]), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8('securevault/v2/kek') }, material, AES, false, ['wrapKey', 'unwrapKey']);
}

async function sealBody(dek, head, entries) {
  const iv = random(12);
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: head }, dek, utf8(JSON.stringify(entries)));
  return { iv: toBase64(iv), data: toBase64(data) };
}

/** Crea una bóveda nueva. Cambiar la clave maestra también pasa por aquí: así cambia todo, incluida la DEK. */
export async function createVault(password, { keyFile = null, entries = [] } = {}) {
  if (password.length < MIN_PASSWORD) throw new Error(`La clave maestra debe tener al menos ${MIN_PASSWORD} caracteres.`);
  const file = { app: 'SecureVault', version: 2, kdf: { name: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: toBase64(random(16)) }, keyFile: Boolean(keyFile) };
  const head = header(file);
  const kek = await deriveKek(password, keyFile, file.kdf);
  const fresh = await crypto.subtle.generateKey(AES, true, ['encrypt', 'decrypt']);
  const iv = random(12);
  file.wrapped = { iv: toBase64(iv), data: toBase64(await crypto.subtle.wrapKey('raw', fresh, kek, { name: 'AES-GCM', iv, additionalData: head })) };
  file.body = await sealBody(fresh, head, entries);
  return openVault(file, password, keyFile); // devuelve la DEK no extraíble y comprueba que abre
}

export function checkFormat(file) {
  const ok = file?.app === 'SecureVault' && file.version === 2 && file.kdf?.name === 'PBKDF2-SHA256'
    && Number.isInteger(file.kdf.iterations) && file.kdf.iterations >= ITERATIONS && file.kdf.iterations <= MAX_ITERATIONS
    && [file.kdf.salt, file.wrapped?.iv, file.wrapped?.data, file.body?.iv, file.body?.data].every((v) => typeof v === 'string');
  if (!ok) throw new Error('El archivo no es una bóveda válida de SecureVault 2.');
  return file;
}

export async function openVault(file, password, keyFile = null) {
  checkFormat(file);
  if (file.keyFile && !keyFile) throw new Error('Esta bóveda también necesita su archivo llave.');
  try {
    const head = header(file);
    const kek = await deriveKek(password, file.keyFile ? keyFile : null, file.kdf);
    const dek = await crypto.subtle.unwrapKey('raw', fromBase64(file.wrapped.data), kek, { name: 'AES-GCM', iv: fromBase64(file.wrapped.iv), additionalData: head }, AES, false, ['encrypt', 'decrypt']);
    const body = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(file.body.iv), additionalData: head }, dek, fromBase64(file.body.data));
    return { file, dek, entries: JSON.parse(new TextDecoder().decode(body)) };
  } catch {
    throw new Error('No se pudo abrir: la clave o el archivo llave no coinciden, o la bóveda fue alterada.');
  }
}

/** Vuelve a cifrar el contenido con un IV nuevo. Devuelve el archivo listo para guardar. */
export async function saveEntries(session, entries) {
  return { ...session.file, body: await sealBody(session.dek, header(session.file), entries) };
}
