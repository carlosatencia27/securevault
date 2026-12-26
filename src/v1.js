/** Lee una bóveda de la versión 1 para pasarla a la 2. La versión 1 no era segura: ver SECURITY.md. */
const KEYS = { auth: 'secure_vault_auth_meta', vault: 'secure_vault_data' };
const OLD_KEYS = [...Object.values(KEYS), 'secure_vault_integrity', 'secure_vault_quick_access', 'secure_vault_quick_lock'];
const fromHex = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));

export const hasV1 = (storage) => Boolean(storage.getItem(KEYS.auth) && storage.getItem(KEYS.vault));
export const removeV1 = (storage) => OLD_KEYS.forEach((k) => storage.removeItem(k));

export async function readV1(storage, password) {
  const auth = JSON.parse(storage.getItem(KEYS.auth));
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(auth.salt), iterations: 100_000 }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  try {
    return await Promise.all(JSON.parse(storage.getItem(KEYS.vault)).map(async ({ site, user, cipher, iv }) => ({
      id: crypto.randomUUID(), site, user,
      password: new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromHex(iv) }, key, fromHex(cipher)))
    })));
  } catch { throw new Error('Esa no es la clave maestra de tu bóveda anterior.'); }
}
