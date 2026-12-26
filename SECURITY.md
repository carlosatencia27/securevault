# Política de seguridad

## Reportar una vulnerabilidad

Abre un aviso privado en la pestaña **Security → Report a vulnerability** de este repositorio. No publiques el detalle en un issue. Incluye los pasos para reproducirlo y su impacto.

## De qué protege

| Situación | ¿Protege? |
|---|---|
| Alguien copia los datos guardados en el navegador o el archivo `.vault` | Sí: solo le queda adivinar la clave, a 600.000 iteraciones por intento |
| Alguien modifica la bóveda | Sí: se detecta al abrir |
| Alguien repone una copia antigua completa | No se detecta |
| Un sitio externo intenta usar el servidor local | Sí: escucha solo en `127.0.0.1` y revisa la cabecera `Host` |
| Un nombre de sitio trae HTML o JavaScript | Sí: se muestra como texto, con CSP estricta y Trusted Types |
| Hay un programa malicioso o una extensión con acceso a la página | No |
| La clave maestra es fácil de adivinar | No: exige 12 caracteres, pero no puede medir si la usas en otro lado |

## Vulnerabilidad corregida en la versión 2

- **Qué pasaba:** la versión 1 guardaba en `localStorage` un valor `masterKeyHash` idéntico a la llave AES de la bóveda.
- **Impacto:** quien leyera `localStorage` podía descifrar todas las contraseñas sin la clave maestra ni el segundo factor.
- **Otras debilidades de la versión 1:** sitios y usuarios sin cifrar, secreto del segundo factor sin cifrar, códigos válidos escritos en la consola y nombres de sitios insertados como HTML.
- **Si usaste la versión 1:** abre la 2 en el mismo navegador y dirección, trae tus datos y acepta borrar la bóveda anterior. Después cambia tus contraseñas más importantes si otra persona pudo acceder a ese equipo.
