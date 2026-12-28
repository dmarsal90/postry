# Informe de remediación (V5)

Rama `fix/internal-remediation-v5`. Checkpoint del estado V4: `d92ecc5`. Sin push ni merge.

## POSTRY-039, 041, 042, 043

| ID | Qué se hizo | Qué no |
|---|---|---|
| 039 | `AGENTS.md` describe la realidad (nodemailer solo como transitiva); un test prohíbe importarla | No se adoptaron los parches `mailparser@3.15.14`/`smtp-server@3.23.4`: arrastran `nodemailer@11.4.0`, publicado el día anterior |
| 041 | Documentación reconciliada con el código; README ejecutado literalmente desde el tarball | Los informes históricos se conservan sin tocar |
| 042 | Ver [ARCHITECTURE_REPORT.md](ARCHITECTURE_REPORT.md) | No hay TypeScript estricto |
| 043 | Capacidades ausentes declaradas en README(.es) | **No se implementaron**: Gmail API, Graph, IMAP, OAuth, sincronización, adjuntos por API, ARC, submission, supresión, anti-spam, Redis, S3 integrado |

## Defectos nuevos (20), todos corregidos

Lista con severidad y test en `MASTER_FINDINGS_STATUS.json` (`V5-001` a `V5-020`). Los más graves:

- **V5-001 (HIGH):** los webhooks de PostgreSQL de V4 fallaban siempre (`rows is not iterable`). V4 no lo vio porque no tenía PostgreSQL.
- **V5-002 (HIGH):** un correo sin autenticar con un cuerpo que imitaba un valor cifrado rompía el listado del buzón cuando no había clave.
- **V5-014 (MEDIUM):** SPF ignoraba el prefijo de `ip6`, así que un remitente IPv6 autorizado por rango daba `fail`.
- **V5-007/008/010 (MEDIUM):** receptor PostgreSQL sin autenticación de dominio, carrera de cuota y paginación que omitía filas.

## Verificación de los cambios V4

| Cambio | Resultado | Test |
|---|---|---|
| Cuotas concurrentes PostgreSQL | La captura local quedaba serializada; la recepción SMTP no (V5-008, corregido) | `contract.audit`: cuota exacta 3 de 12 |
| Webhooks fuera de la transacción | Separación correcta, pero el método fallaba (V5-001) y podía no ver eventos recién creados (V5-018) | `test/postgres-queue.test.js`, `resilience.audit` |
| AAD contextual AES-GCM | Correcto | cifrado movido entre tenant, fila y campo falla en ambos backends |
| Compatibilidad `pe1` | Correcta | `test/` y `evidence/upgrade.mjs` |
| Rotación de claves | Correcta, con reinicio | `contract.audit` |
| Migraciones | Correctas desde las 10 versiones anteriores | `evidence/upgrade-history.log` |
| Aislamiento multi-tenant | Correcto; ids mal formados daban 500 en PostgreSQL (V5-004) | `contract.audit` |
| Paridad SQLite/PostgreSQL | Había divergencias (V5-003 a 013) | `contract.audit`, `resilience.audit` |
