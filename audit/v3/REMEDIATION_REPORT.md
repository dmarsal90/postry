# Informe de remediación

Fecha: 2026-12-26. Rama `remediation/v3`, sobre `2aef0b8`.

## Código

| Área | Cambios |
|---|---|
| `src/dkim.js`, `src/dsn.js` | Interoperabilidad RFC 6376, límites, parsers lineales, DSN con token |
| `src/smtp-transport.js` | Bloqueo de redes, IP fijada, clasificación de errores, incertidumbre, SMTPUTF8, plazo de sesión |
| `src/delivery.js` (nuevo) | Entrega y reintentos compartidos |
| `src/access.js` (nuevo) | Permisos, límites, fechas, tope por IP |
| `src/vault.js` (nuevo) | Cifrado opcional en reposo |
| `src/webhook.js` (nuevo) | Firma, verificación y envío de webhooks |
| `src/index.js`, `src/postgres-store.js`, `src/postgres-queue.js` | Migraciones, resolución de inciertos, claves, borrado, retención, paginación, revalidación, captura local, API |
| `src/client.js`, `bin/postry.js` | SDK y CLI para lo anterior |
| `docs/`, README, ejemplo, CI, package.json | Contrato, documentación y gates |

## Atajos deliberados (marcados `shortcut:`)

- La paginación por fecha puede repartir mal filas del mismo milisegundo.
- La cuota de almacenamiento en PostgreSQL puede excederse por unos mensajes con entregas concurrentes.

Estado por hallazgo: [MASTER_FINDINGS_STATUS.json](MASTER_FINDINGS_STATUS.json) y [NEW_FINDINGS.json](NEW_FINDINGS.json).
