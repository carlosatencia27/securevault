import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';

/** Sirve solo los archivos de la aplicación, solo a este equipo. */
const PORT = Number(process.env.PORT ?? 5173);
const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css' };
const FILES = ['index.html', 'src/app.js', 'src/crypto.js', 'src/passwords.js', 'src/v1.js', 'src/style.css'];
const HOSTS = [`localhost:${PORT}`, `127.0.0.1:${PORT}`];
const HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src https://api.pwnedpasswords.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store', 'cross-origin-opener-policy': 'same-origin'
};

createServer(async (req, res) => {
  // Revisar Host evita que un sitio externo llegue aquí apuntando su dominio a 127.0.0.1 (DNS rebinding).
  if (!HOSTS.includes(req.headers.host)) return res.writeHead(403).end();
  const file = req.url === '/' ? 'index.html' : req.url.slice(1);
  if (req.method !== 'GET' || !FILES.includes(file)) return res.writeHead(404, HEADERS).end();
  res.writeHead(200, { ...HEADERS, 'content-type': `${TYPES[file.split('.').pop()]}; charset=utf-8` });
  res.end(await readFile(new URL(file, import.meta.url)));
}).listen(PORT, '127.0.0.1', () => console.log(`SecureVault: http://localhost:${PORT}  (Ctrl+C para cerrar)`));
