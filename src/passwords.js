const GROUPS = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%&*()-_=+?'];

/** Número al azar en [0, max) sin sesgo: descarta los valores que harían más probables a los primeros. */
export function randomBelow(max) {
  const limit = Math.floor(2 ** 32 / max) * max;
  const box = new Uint32Array(1);
  do crypto.getRandomValues(box); while (box[0] >= limit);
  return box[0] % max;
}

/** Contraseña con al menos un carácter de cada grupo. No usa los que se confunden al leer: l, I, O, 0, 1. */
export function generatePassword(length = 20) {
  const pick = (set) => set[randomBelow(set.length)];
  const chars = [...GROUPS.map(pick), ...Array.from({ length: length - GROUPS.length }, () => pick(GROUPS.join('')))];
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomBelow(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** Contraseñas cortas o repetidas. Devuelve ids, nunca las contraseñas. */
export function audit(entries) {
  const byPassword = Map.groupBy(entries, (e) => e.password);
  return {
    weak: entries.filter((e) => e.password.length < MIN_LENGTH || new Set(e.password).size < 6).map((e) => e.id),
    repeated: [...byPassword.values()].filter((group) => group.length > 1).map((group) => group.map((e) => e.id))
  };
}
const MIN_LENGTH = 12;

/**
 * Consulta Have I Been Pwned sin revelar la contraseña: solo se envían los 5 primeros caracteres de su SHA-1
 * y la comparación final ocurre aquí. Devuelve cuántas veces apareció en filtraciones.
 */
export async function timesLeaked(password, request = fetch) {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password));
  const hash = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const response = await request(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { 'Add-Padding': 'true' }, referrerPolicy: 'no-referrer' });
  if (!response.ok) throw new Error('No se pudo consultar Have I Been Pwned. Inténtalo más tarde.');
  const line = (await response.text()).split('\n').find((l) => l.startsWith(`${hash.slice(5)}:`));
  return line ? Number(line.split(':')[1]) : 0;
}
