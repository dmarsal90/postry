# Estado de Postry

Actualizado: 2026-12-27

## Veredicto vigente

`NOT_READY`. Remediación interna V5 en la rama `fix/internal-remediation-v5`, sin merge, push, despliegue ni publicación. Pendiente: licencia, revisión humana independiente, CI remoto con CodeQL, SMTP público, entregabilidad y proveedores. Detalle en [`audit/v5/RELEASE_VERDICT.md`](../audit/v5/RELEASE_VERDICT.md).

## V6 en curso (rama `feat/postry-product-completion-v6`)

Plan aprobado: [`audit/v6/PLAN.md`](../audit/v6/PLAN.md). Fase A cerrada (V6-001). Fase B empezada: `access`, `domain-verification`, `dsn`, `mime`, `rules`, `vault`, `webhook`, `smtp-transport`, `delivery`, `domain-auth`, `dkim`, `inbound-smtp`, `http-api`, los dos esquemas, `postgres-queue`, `postgres-store` e `index` en TypeScript estricto (pendientes: `client`, `domain-diagnostics`, `provider-adapters`, `s3-object-store`; las filas de base de datos son `any`). Las dos fachadas están separadas por responsabilidad en `src/sqlite/` y `src/postgres/` (ADR 0003); no hay capa de aplicación común porque una API es síncrona y la otra asíncrona.

Tras la separación: suites con los mismos resultados en Node 22 y 24, instalación limpia correcta con tipos de consumidor, 51 mutaciones detectadas y 1 superviviente equivalente (`audit/v6/evidence/mutate-generated.mjs`). Fases C–G sin empezar.

Revisión SOLID y de paridad ([`audit/v6/ARCHITECTURE_REPORT.md`](../audit/v6/ARCHITECTURE_REPORT.md)): corregidas las diferencias de permisos, errores y campos entre backends, el encolado duplicado, el ciclo de importación y las opciones desconocidas ignoradas. `npm run check`, `npm test` y `npm run pack:check` correctos; en Node 22 y 24 con PostgreSQL 17.12: producto 43/43, V1 34/37, V2 49/51, V3 163/163, V5 49/49, V6 20/20 (los 5 fallos son históricos); 51 mutaciones detectadas y 1 superviviente equivalente. La instalación limpia no se repitió tras estos cambios.

Fase C: `MailStore` dividido en puertos; `cc`/`bcc`/`replyTo`/cabeceras, envío programado y cancelación, supresiones y replay, plantillas versionadas y adjuntos (esquema SQLite 13, PostgreSQL 9). Gate: `npm run check` (0 errores), `npm test`, `npm run pack:check`; en Node 22 y 24 con PostgreSQL 17.12: producto 43/43, V1 34/37, V2 49/51 (5 fallos históricos), V3 163/163, V5 49/49, V6 50/50; instalación limpia desde el paquete y tipos de consumidor correctos en Node 22. No entran: drafts con adjuntos, análisis antivirus, quejas ARF, barrido de ficheros huérfanos ni el autor del replay. Mutaciones: 51 detectadas y 1 superviviente conocida (`smtp-uncertain-to-next-mx`).

Cierre de la fase B: todo `src/` en TypeScript estricto, configuración `mode`/`database`/`queue`/`storage` validada y ADR 0004. Gate: `npm run check` (0 errores, 126 avisos), `npm test`, `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43, V1 34/37, V2 49/51 (5 fallos históricos), V3 163/163, V5 49/49 (Node 22 y 24), V6 52/52; instalación limpia y tipos de consumidor en Node 22; mutaciones: 51 detectadas, 1 superviviente conocida. Siguen pendientes de A01–A04: filas de base de datos como `any` y contratos de proveedores, secretos y auditoría, que llegan con las fases D–F.

Fase D, entrega 1 (autorización de cuentas Google y Microsoft con OAuth2 + PKCE; esquema PostgreSQL 10). Gate: `npm run check` (0 errores, 132 avisos), `npm test`, `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43, V1 34/37, V2 49/51 (5 fallos históricos), V3 163/163, V5 49/49, V6 68/68; instalación limpia y tipos de consumidor en Node 22; mutaciones: 51 detectadas, 1 superviviente conocida. Probado solo contra un proveedor simulado; sin envío ni sincronización.

Fase D, entrega 2 (envío opcional por Gmail API y Microsoft Graph según el remitente; sin cambio de esquema). Gate: `npm run check` (0 errores, 133 avisos), `npm test`, `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43, V1 34/37, V2 49/51 (los mismos 5 fallos históricos), V3 163/163, V5 49/49, V6 88/88; instalación limpia y tipos de consumidor en Node 22; mutaciones: 51 detectadas, 1 superviviente conocida. Probado solo contra un proveedor simulado; sin sincronización. Pendiente de verificar con cuentas reales: tratamiento de `Bcc` (hoy se rechaza), reescritura de `From`/`Message-ID` y límites de tamaño.

Fase D, entrega 3 (servidor SMTP propio por conexión con contraseña de aplicación u OAuth2, TLS verificado y bloqueo de destinos privados; sin cambio de esquema). Gate: `npm run check` (0 errores, 136 avisos), `npm test`, `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43, V1 34/37, V2 49/51 (los mismos 5 fallos históricos, explicados en `audit/v5/REGRESSION_REPORT.md`), V3 163/163, V5 49/49, V6 100/100; instalación limpia y tipos de consumidor en Node 22; mutaciones: 51 detectadas, 1 superviviente conocida. Probado solo contra un servidor SMTP local con certificado propio; ningún servidor real.

Corrección de los 5 fallos históricos, en las pruebas y sin cambios de producto: POSTRY-013, POSTRY-014 y V2-005 firmaban `DKIM-Signature` con CRLF final (contra RFC 6376 3.7); POSTRY-004 esperaba 409 donde se responde 403 a propósito (V2-020); POSTRY-029 entregaba a loopback sin `allowPrivateMx`. Node 22 y 24 con PostgreSQL 17.12: V1 37/37, V2 51/51. El CI ejecuta ahora también V1 y V2; el comando completo del CI da 400/400 en ambas versiones. Los informes de V5 y anteriores describen el estado previo y no se han reescrito.

Fase D, entrega 4 (recepción por IMAP con sincronización incremental manual y deduplicación; PostgreSQL pasa al esquema 11; dependencia opcional `imapflow` 2.15.2, MIT). Gate: `npm run check` (0 errores, 142 avisos), `npm test`, `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI (V1, V2, V3, V5 y V6) 412/412; instalación limpia y tipos de consumidor en Node 22; mutaciones: 51 ejecutadas, 1 superviviente conocida. Probado contra un servidor IMAP simulado y, a mano, contra Dovecot 2.4.1 local (TLS y STARTTLS); ningún proveedor real. Sin sincronización programada ni por las API de Gmail o Graph.

Fase E, entrega 1 (auditoría por proyecto, claves restringidas por remitente e IP, límite de fallos de autenticación; SQLite esquema 14, PostgreSQL 12). Gate: `npm run check` (0 errores, 144 avisos), `npm test`, `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI 419/419; instalación limpia y tipos de consumidor en Node 22; mutaciones: 52 ejecutadas, 1 superviviente conocida. Sin límite por cuenta, retención de auditoría ni registro a prueba de manipulación.

Fase E, entrega 2 (leído, carpetas, etiquetas, búsqueda, responder y reenviar; SQLite esquema 15, PostgreSQL 13). Gate: `npm run check` (0 errores, 146 avisos), `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI 428/428; instalación limpia y tipos de consumidor en Node 22; mutaciones: 52 ejecutadas, 1 superviviente conocida. Se actualizó en `test/postry.test.js` la lista esperada de columnas. No se busca en el cuerpo y las carpetas no se sincronizan con IMAP.

Fase E, entrega 3 (reglas de recepción, catch-all opcional, `postmaster`/`abuse`, liberación de cuarentena y puerto `scanner`; SQLite esquema 16, PostgreSQL 14). Gate: `npm run check` (0 errores, 146 avisos), `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI 439/439; instalación limpia y tipos de consumidor en Node 22; mutaciones: 52 ejecutadas, 1 superviviente conocida. Una primera pasada detectó que dos buzones o reglas creados a la vez podían ordenarse al azar; corregido y cubierto. Se actualizó en `test/postry.test.js` la lista esperada de columnas. Sin motor antivirus incluido.

Fase E, entrega 4 (usuarios, roles `admin`/`member`, tokens limitados a sus buzones e inicio de sesión opcional; SQLite esquema 17, PostgreSQL 15). Gate: `npm run check` (0 errores, 148 avisos), `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI 450/450; instalación limpia y tipos de consumidor en Node 22; mutaciones: 52 ejecutadas (una, adaptada a la nueva línea de autenticación y ejecutada aparte), 1 superviviente conocida. Sin API ni CLI para administrar usuarios, segundo factor ni recuperación de contraseña.

Fase E, entrega 5 (submission autenticada con STARTTLS o TLS implícito; sin cambio de esquema). Incluye la corrección de una sesión que sobrevivía a un cambio de contraseña hecho durante el inicio de sesión. Gate: `npm run check` (0 errores, 152 avisos), `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI 460/460; instalación limpia y tipos de consumidor en Node 22; mutaciones: 52 ejecutadas, 1 superviviente conocida. No probada con clientes de correo reales.

Fase E, entrega 6 (reenvío automático como mensaje nuevo a direcciones confirmadas; SQLite v18, PostgreSQL v16; sin SRS ni ARC). Incluye la corrección del espacio duplicado en asuntos con dos puntos. Gate: `npm run check` (0 errores, 152 avisos), `npm run pack:check`; Node 22 y 24 con PostgreSQL 17.12: producto 43/43 y el comando del CI 470/470; instalación limpia y tipos de consumidor en Node 22; mutaciones: 52 ejecutadas, 1 superviviente conocida. No probado contra servidores de correo reales.

Gate en este punto (Node 22 y 24 con PostgreSQL 17.12): producto 43/0, V1 34/3, V2 49/2, V3 163/0, V5 49/0, V6 14/0; `npm run check` correcto; instalación limpia del tarball correcta. Los 5 fallos son los históricos.

Mutaciones tras convertir el transporte: 47 de V5 detectadas, 1 superviviente equivalente (`smtp-uncertain-to-next-mx`); las 4 que ya no encajan con el JavaScript generado se repiten en `audit/v6/evidence/mutate-generated.mjs`, todas detectadas.

## Gate V5 ejecutado

| Comando | Resultado |
|---|---|
| `npm test` (Node 22.22.2, sin PostgreSQL) | 34 PASS, 0 FAIL, 9 SKIP |
| `npm test` con PostgreSQL 17.12, Node 22.13.0 / 22 / 24 / 26 | 43 PASS, 0 FAIL, 0 SKIP |
| `node --test 'audit/v3/tests/*.audit.mjs'` | 163 PASS |
| `node --test 'audit/v5/tests/*.audit.mjs'` | 49 PASS |
| `node --test 'audit/tests/*.audit.mjs'` / `'audit/v2/tests/*.audit.mjs'` | 34/3 y 49/2 (fallos históricos explicados) |
| `npm run check` | PASS; 0 errores ESLint |
| `npm run pack:check` | PASS, 71 archivos |

Resultados completos: [`audit/v5/TEST_RESULTS.md`](../audit/v5/TEST_RESULTS.md). Estados anteriores: `audit/v3/`, `audit/v4/` y el historial de git.

Fase E, entrega 7 (MTA-STS en la entrega directa; RFC 8461; SQLite v19, PostgreSQL v17; sin DANE ni TLSRPT). Gate: `npm run check` (0 errores, 155 avisos), `npm run pack:check` (209 archivos); Node 22 y 24 con PostgreSQL 17.12: producto 42/43 (1 omitida, solo exigida en CI) y regresión 476/476. No se repitieron la instalación limpia ni las mutaciones. No probado contra dominios ni servidores reales.

Fase F, entrega 1 (mensaje y eventos, entregas, claves, `/ready`, `/metrics`; sin cambios de esquema; se corrige la espera de 30 s por prueba en `submission.audit.mjs`). Gate local: `npm run check` (0 errores, 155 avisos), `npm run pack:check` (213 archivos), pruebas con SQLite en Node 22. PostgreSQL y Node 24/26 se comprueban en el CI del PR: Docker no arrancaba contenedores en el equipo local.

Fase F, entrega 2 (webhooks HTTPS: hasta 10 destinos por proyecto, bloqueo SSRF, rotación de secreto con 24 h de solape, 8 intentos y reencolado de fallidos; SQLite v20, PostgreSQL v18). Gate: `npm run check` (0 errores, 158 avisos), `npm run pack:check` (217 archivos), `npm test` en Node 22 (42 correctas, 1 omitida); regresión con PostgreSQL 17.12: Node 24 492/492, Node 22 491/492. El fallo de Node 22 es la prueba de límite de inicios de sesión en SQLite, que sola pasa 3/3 (causa probable, no confirmada: pausa del equipo dentro de la ventana de 60 s). No se repitieron la instalación limpia ni las mutaciones. Probado solo contra receptores HTTPS locales.

Fase F, entrega 2, correcciones antes de fusionar: el worker ya no espera a los destinos (5 en curso por destino, turnos entre proyectos), cambiar destinos exige lo mismo que crear claves, y un destino solo se guarda si responde a un reto. `npm run check` (0 errores), `npm run pack:check`, `npm test` en Node 22 (42 correctas, 1 omitida); regresión con PostgreSQL 17.12 en Node 22 y 24: 496/498. Las 2 que fallan son POSTRY-029, que consulta DNS real para dominios `.test` y espera 700 ms; la consulta tardó 5,4 s en este equipo y sola pasa 3/3.

Fase F, entrega 3 (CLI: `stop`, `health`, `config validate`, `migrate`, `backup`, `restore`, `domains`, `mailboxes`, `queue`; `start` con envío por archivo de configuración; sin cambios de esquema). Gate: `npm run check` (0 errores, 202 avisos), `npm run pack:check` (219 archivos), `npm test` en Node 22 (42 correctas, 1 omitida); regresión con PostgreSQL 17.12 en Node 22 y 24: 502/503. Falla una variante de POSTRY-029, la prueba que depende de DNS real. Tras la regresión solo cambiaron anotaciones de tipos en `bin/` y se repitieron `check` y las pruebas de la CLI. Envío probado contra un servidor local; no en Windows ni contra servidores reales.

Fase F, entrega 3, corrección antes de fusionar: `init`, `key create` y `key rotate` ya no muestran la clave; la escriben en `--key-file` (archivo nuevo, `600`). Local: `npm run check` (0 errores, 211 avisos), `npm run pack:check`, `npm test` (34 pasan, 9 omitidas sin PostgreSQL), `node --test audit/v6/tests/cli.audit.mjs` (5 pasan, 1 omitida sin PostgreSQL). El primer CI de la corrección falló en Node 22, 24 y 26 porque la prueba de claves de `audit/v3` seguía llamando a la CLI sin `--key-file`; corregida, junto con `audit/v5/evidence/clean-install.mjs`. Después, en Node 22: regresión sin PostgreSQL con 350 correctas, 153 omitidas y 1 fallo de POSTRY-029 (7/7 en cinco repeticiones aisladas); instalación limpia del paquete correcta. Falta CI.

Fase F, entrega 4 (exportación por proyecto en SQLite y PostgreSQL; backup SQLite cifrado; sin cambios de esquema). Gate en Node 22 con PostgreSQL 17.12 desechable y base vacía: `npm run check` (0 errores), `npm run pack:check` (223 archivos), `npm test` (42 correctas, 1 omitida), regresión 509/509; instalación limpia del paquete correcta antes del último arreglo interno de la exportación SQLite. No probado: Windows, volúmenes grandes ni el límite de 64 GiB de un backup cifrado.

Windows: CI en `windows-latest` con Node 22 y 24 (`npm test` y regresión sin PostgreSQL). Se omiten allí las pruebas de permisos POSIX, la de MTA-STS contra `mta-sts.localhost` (Windows no resuelve `*.localhost`) y la de volumen: 3000 mensajes en cola tardan unos 4 s en Linux y 70 s o más en el runner de Windows. Sin probar: PostgreSQL en Windows y los permisos reales de NTFS.

Retención desde la CLI (`postry purge --older-than-days N`; sin cambios de esquema). `purge` en PostgreSQL falla si hay adjuntos que borrar y no hay `attachmentStore`; en SQLite los ficheros se listan dentro de la transacción. Gate local en Node 22.22.2 con PostgreSQL 17.12 desechable y base vacía: `npm run check` (0 errores), `npm test` (42 correctas, 1 omitida), `npm run pack:check` (223 archivos), regresión 511/511. No se ha repetido la instalación limpia del tarball ni se ha probado en Windows ni con cron real.
