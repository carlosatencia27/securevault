/** Reproduce cómo guardaba los datos la versión 1. Solo con datos inventados. */
const hex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');

export async function makeV1(password, items) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const params = { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100_000 };
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits', 'deriveKey']);
  const key = await crypto.subtle.deriveKey(params, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const vault = await Promise.all(items.map(async ({ site, user, password: secret }) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    return { site, user, cipher: hex(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(secret))), iv: hex(iv), tag: '', id: 1 };
  }));
  const masterKeyHash = hex(await crypto.subtle.deriveBits(params, material, 256));
  return { secure_vault_auth_meta: JSON.stringify({ masterKeyHash, salt: [...salt], mfaSecret: 'JBSWY3DPEHPK3PXP', isSetup: true }), secure_vault_data: JSON.stringify(vault) };
}

export function memoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return { getItem: (k) => map.get(k) ?? null, setItem: (k, v) => map.set(k, String(v)), removeItem: (k) => map.delete(k), get length() { return map.size; } };
}
