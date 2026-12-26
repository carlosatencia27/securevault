# SecureVault

[![CI](https://github.com/carlosatencia27/securevault/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/securevault/actions/workflows/ci.yml)

> **In English:** a local-first password manager built only on the Web Crypto API (PBKDF2 → HKDF → AES-256-GCM envelope encryption), with an optional key file and no runtime dependencies. Version 1 stored a "password hash" that was actually the encryption key. The repository includes a test that reproduces the flaw and the redesign that fixes it.

**Gestor de contraseñas que funciona solo en tu equipo.** Sin servidor, sin cuenta y sin dependencias en ejecución: el cifrado usa únicamente lo que ya trae el navegador.

![Bóveda abierta con el resultado de la revisión de contraseñas](docs/boveda.png)

## La falla que originó esta versión

La primera versión guardaba en el navegador un "hash" de la clave maestra para comprobarla al entrar. El problema: ese hash y la llave de cifrado se calculaban **exactamente igual**.

```text
hash guardado     = PBKDF2(clave, sal, 100.000, SHA-256) → 256 bits
llave de cifrado  = PBKDF2(clave, sal, 100.000, SHA-256) → 256 bits   ← el mismo valor
```

Quien copiara los datos del navegador podía abrir la bóveda sin conocer la clave maestra y sin el código de segundo factor. [`tests/v1.test.js`](tests/v1.test.js) reproduce el ataque con datos inventados y comprueba que ya no es posible.

## Diseño actual

```mermaid
flowchart LR
  C[Clave maestra] --> P[PBKDF2-SHA256<br/>600.000 iteraciones]
  P --> H[HKDF]
  F[Archivo llave<br/>opcional] --> H
  H --> KEK[Llave que envuelve]
  KEK -->|AES-256-GCM| DEK[Llave aleatoria<br/>de la bóveda]
  DEK -->|AES-256-GCM| D[(Todo el contenido)]
```

- **No se guarda ningún hash de la clave.** La clave es correcta si logra abrir la llave de la bóveda.
- **Se cifra todo**, también los nombres de los sitios y los usuarios, que antes quedaban a la vista.
- **La cabecera está autenticada:** cambiar las iteraciones o la versión en el archivo impide abrirlo.
- **El segundo factor es real.** El código de seis dígitos de la versión 1 no protegía nada, porque su secreto estaba guardado al lado. El archivo llave sí participa en el cifrado.

## Qué hace

- Guarda, busca, edita y genera contraseñas sin sesgo en el azar.
- Señala las cortas y las repetidas.
- Consulta [Have I Been Pwned](https://haveibeenpwned.com/Passwords) solo cuando lo pides, enviando 5 caracteres del hash y nunca la contraseña.
- Se bloquea tras 5 minutos sin uso y borra el portapapeles a los 30 segundos.
- Exporta una copia cifrada que abre en otro equipo, e importa los datos de la versión 1.

## Probarlo

Necesitas [Node.js 22 o superior](https://nodejs.org).

```bash
git clone https://github.com/carlosatencia27/securevault
cd securevault
npm start          # abre http://localhost:5173
```

Pruebas:

```bash
npm ci
npm test                          # 16 pruebas de cifrado, azar y migración
npx playwright install chromium
npm run e2e                       # 8 pruebas en un navegador real
```

## Limitaciones y qué mejoraría

- **Es un proyecto de portafolio y nadie externo lo ha auditado.** Para tus contraseñas importantes usa un gestor con auditorías públicas, como Bitwarden o KeePassXC.
- No protege de un equipo infectado: un programa malicioso puede leer lo que escribes o la bóveda mientras está abierta.
- PBKDF2 resiste menos que Argon2id a los ataques con tarjetas gráficas. Se usa porque viene en el navegador y evita dependencias; Argon2id sería el siguiente cambio.
- JavaScript no permite borrar la memoria con certeza. Bloquear elimina las referencias, no garantiza que no quede rastro.
- Quien pueda escribir en tu navegador podría reponer una copia antigua de la bóveda. No la podría leer.
- La clave maestra no se puede cambiar todavía si la bóveda usa archivo llave.
- Borrar los datos del navegador borra la bóveda: guarda una copia.

## Licencia

MIT © Carlos Daniel Atencia. Más detalle en [SECURITY.md](SECURITY.md).

---

**Created By: Carlos Atencia**
