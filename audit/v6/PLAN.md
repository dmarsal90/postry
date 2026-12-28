# Plan V6 (pendiente de aprobación)

Base: [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md): 110 requisitos; 72 parciales o ausentes y 2 sin verificar.

## Fases

Cada fase termina con: suites V1–V6 en SQLite y PostgreSQL, `npm run check`, instalación limpia del tarball, matriz actualizada y commits pequeños. Cada capacidad nueva lleva pruebas negativas y de aislamiento por tenant.

| Fase | Contenido | Requisitos |
|---|---|---|
| A. Corrección | V6-001 (base ya envenenada). Migración que distingue un valor sellado real del texto que lo imita | — |
| B. Arquitectura | TypeScript estricto con `dist/`, módulo a módulo; capas domain/application/infrastructure; puertos; fachadas divididas; configuración `mode/database/queue/storage` validada | M16, A01–A06 |
| C. Mensajería | cc, bcc, replyTo, cabeceras; adjuntos con BlobStorage local; programar y cancelar; supresiones; replay; plantillas versionadas | C05–C09, C17, C19, C21, C22, M20, G11 |
| D. Proveedores | SecretStore cifrado, OAuth2 con PKCE, conexiones por tenant, Gmail, Graph, SMTP/IMAP, sincronización, enrutamiento hybrid | M12, M13, M15, P01–P06 |
| E. Identidad y buzón | Usuarios, roles y tokens de usuario; leído, carpetas, búsqueda, responder; reglas, catch-all, cuarentena; auditoría; submission 587/465; MTA-STS; ARC | M09, A08, A09, C03, C24–C29, G03, G05, G08, G12, G13 |
| F. API y operación | Endpoints que faltan, webhooks HTTPS múltiples sin SSRF, `/ready`, `/metrics`, CLI completa, Redis/BullMQ, S3 conectado, exportación, backups cifrados | M04, M07, M22, M23, I04, I06, G14–G16 |
| G. Entrega | Dashboard, ejemplos (Express, curl, Laravel, Spring), Dockerfile, cobertura, format check, documentación | M05, M10, M17, I08–I10, Q04–Q07, Q09 |

## Decisiones que propongo (ADR, salvo que prefieras otra cosa)

| Tema | Propuesta | Motivo |
|---|---|---|
| Monorepo (M02) | Seguir con un paquete y subpaths | El prompt pide no crear paquetes vacíos |
| Hono, Zod, Drizzle | No añadirlos: `node:http`, un validador propio central y SQL tras repositorios | El prompt admite alternativas justificadas |
| Gmail y Graph | `fetch` nativo, sin SDK de Google ni Microsoft | Menos cadena de suministro |
| IMAP cliente | Añadir `imapflow`, opcional | No conviene escribir el protocolo a mano |
| Redis | Añadir `bullmq` como dependencia opcional | Lo pide el prompt |
| Dashboard | Ampliar el actual sin React | No añade build ni dependencias |
| Cobertura | `node --test --experimental-test-coverage` | Sin dependencia nueva |

`imapflow` y `bullmq` son dependencias nuevas: verificaré su documentación y licencia antes de añadirlas.

## Lo que no puedo cerrar yo

| Qué | Qué hace falta |
|---|---|
| Gmail, Outlook e IMAP reales | Cuentas de prueba y app OAuth tuyas; quedarán `IMPLEMENTED_NOT_VERIFIED` con simuladores de protocolo |
| SMTP público, DNS, entregabilidad | Staging con IP, dominio y puerto 25 |
| CI remoto y CodeQL | Autorizar push |
| Licencia | Tu decisión |
| Revisión independiente | Otra persona o equipo |
| DANE | Un resolutor con validación DNSSEC; `node:dns` no lo da. Se declarará no soportado |
| IMAP servidor propio | El prompt lo deja como fase avanzada opcional; no lo incluyo |

Por eso, al terminar, el veredicto seguirá siendo `NOT_READY` aunque el trabajo interno esté completo.

## Riesgo de entorno

El disco `/` tiene unos 2 GB libres. Las pruebas de Redis y MinIO necesitan imágenes nuevas y pueden no caber.
