# Trazabilidad de requisitos (V6, línea base)

Fuente: `POSTRY_PROMPT_MAESTRO_CODEX.md` (sha256 `f2c3328d6d59a2c70299ecd8d90744210974947bc69f7ca3e1cc050ac88f9c34`), contrastado con el código de `237e856`, no con la documentación. Los identificadores M/A/C/P/I/G/Q son de esta matriz.

`IMPLEMENTED_VERIFIED` significa probado en local; nunca contra Internet ni proveedores reales.

| Estado | Requisitos |
|---|---|
| IMPLEMENTED_VERIFIED | 60 |
| IMPLEMENTED_NOT_VERIFIED | 5 |
| PARTIAL | 35 |
| NOT_IMPLEMENTED | 10 |
| Total | 110 |

## §3 Modos y distribución

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| M01 | Paquete npm `postry` embebible, sin servicios externos | IMPLEMENTED_VERIFIED | evidence V5 clean-install |
| M02 | Monorepo con workspaces y paquetes optativos | PARTIAL | paquete único por decisión (ADR 0004); sin workspaces |
| M03 | API embedded sin listeners implícitos, close idempotente | IMPLEMENTED_VERIFIED | test/postry.test.js; architecture.audit |
| M04 | Standalone: REST, receptor SMTP y worker por CLI | IMPLEMENTED_VERIFIED | `postry start --config`; captura, relay o directo (`cli.audit.mjs`, solo loopback) |
| M05 | Docker opcional para standalone | NOT_IMPLEMENTED | no hay Dockerfile |
| M06 | CLI init, doctor, start, keys, version | IMPLEMENTED_VERIFIED | clean-install; access.audit |
| M07 | CLI stop, config validate, migrate, backup, restore, domains, mailboxes, queue, health | IMPLEMENTED_VERIFIED | `bin/postry.js`; `cli.audit.mjs` |
| M08 | SDK HTTP tipado sin secretos en navegador | IMPLEMENTED_NOT_VERIFIED | client.js + types; sin errores tipados ni reintentos |
| M09 | Cliente de buzón con token de usuario separado | IMPLEMENTED_VERIFIED | token de usuario limitado a sus buzones; `PostryClient.signIn` (`users.audit.mjs`) |
| M10 | Dashboard opcional | PARTIAL | buzones y cola de solo lectura |
| M11 | Modo local/sandbox | IMPLEMENTED_VERIFIED | suite y clean-install |
| M12 | Modo native (MX directo y recepción pública) | PARTIAL | existe vía `smtpTransport`/`allowPublicSmtp`; sin `mode`; sin infraestructura real |
| M13 | Modo connected (Gmail, Graph, SMTP/IMAP) | PARTIAL | autorización, envío por Gmail API y Graph, SMTP por conexión y recepción IMAP (simuladores y Dovecot local); sin cuentas reales ni sincronización por API de Gmail o Graph |
| M14 | SMTP saliente por relé externo autenticado | IMPLEMENTED_VERIFIED | v6 verification.audit |
| M15 | Modo hybrid con políticas de enrutamiento | PARTIAL | enrutado por remitente entre cuenta conectada y SMTP/captura; sin políticas por dominio |
| M16 | Configuración `mode/database/queue/storage` con esquema validado | PARTIAL | esquema validado (`config.audit.mjs`); solo modo local y drivers sqlite/local; PostgreSQL por `PostgresStore` |
| M17 | `.env.example` y precedencia documentada | NOT_IMPLEMENTED | no existe |
| M18 | SQLite por defecto, WAL, foreign keys, busy timeout, migraciones | IMPLEMENTED_VERIFIED | sqlite-schema.js; upgrade-history |
| M19 | Cola persistente con leases, backpressure y recuperación | IMPLEMENTED_VERIFIED | resilience.audit |
| M20 | Ficheros binarios fuera de la base con checksum y GC | PARTIAL | adjuntos de salida fuera de la base con SHA-256, borrados en `purge` (`messaging.audit.mjs`); sin barrido de huérfanos; el MIME entrante sigue en la base |
| M21 | PostgreSQL opcional | IMPLEMENTED_VERIFIED | contract.audit |
| M22 | Redis/BullMQ opcional | NOT_IMPLEMENTED | - |
| M23 | S3/R2/MinIO opcional | PARTIAL | `S3ObjectStore` conectado a la CLI con PostgreSQL; `audit/v6/tests/s3.audit.mjs` contra SeaweedFS local, fuera de CI; sin R2 ni proveedor real, sin multipart |

## §4 Arquitectura y datos

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| A01 | Hexagonal/DDD: dominio independiente | PARTIAL | rules/access puros; fachadas mezclan aplicación y SQL |
| A02 | TypeScript estricto | PARTIAL | todo `src/` en strict; las filas de base de datos siguen siendo `any` |
| A03 | Repositorios/puertos para ambos motores | IMPLEMENTED_VERIFIED | puertos por responsabilidad y módulos por backend (ADR 0003), `parity.audit.mjs` |
| A04 | Contratos MailTransport, MailReceiver, MailboxSync, *Repository, JobQueue, BlobStorage, SecretStore, AuditSink | PARTIAL | puertos de `MailStore` y `BlobStore`; faltan los de proveedores, secretos, sincronización y auditoría |
| A05 | Framework HTTP (Hono) y esquemas (Zod) o equivalente | IMPLEMENTED_VERIFIED | equivalente justificado: `node:http` y validación central (ADR 0004) |
| A06 | ORM (Drizzle) o alternativa justificada por ADR | IMPLEMENTED_VERIFIED | SQL directo justificado (ADR 0004) |
| A07 | Modelo: tenants, projects, API keys, dominios, mailboxes, alias, mensajes, destinatarios, hilos, outbox, eventos | IMPLEMENTED_VERIFIED | DATA_SCHEMA; contract.audit |
| A08 | Modelo: users, memberships, roles/permissions | IMPLEMENTED_VERIFIED | usuarios, pertenencias y roles `admin`/`member`; los permisos se derivan del rol (`users.audit.mjs`) |
| A09 | Modelo: identidades remitentes, folders/labels, attachments, inbound routes, provider connections, sync cursors, suppressions, quarantines, audit events, key versions | NOT_IMPLEMENTED | `quarantined` es solo un estado por DMARC |

## §5 Correo y entrega

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| C01 | Dominios con prueba DNS y revalidación | IMPLEMENTED_VERIFIED | v2/v3 audit |
| C02 | Buzones y alias | IMPLEMENTED_VERIFIED | contract.audit |
| C03 | Reglas de recepción | IMPLEMENTED_VERIFIED | `createRule`: filtros por remitente y asunto (`inbound-rules.audit.mjs`) |
| C04 | Envío from, to, asunto, texto, HTML, idempotency key | IMPLEMENTED_VERIFIED | contract.audit |
| C05 | cc, bcc, replyTo, headers permitidos | IMPLEMENTED_VERIFIED | `messaging.audit.mjs`, ambos backends |
| C06 | Adjuntos en envío y lectura | IMPLEMENTED_VERIFIED | envío y lectura (enviados y recibidos), `messaging.audit.mjs`; drafts sin adjuntos |
| C07 | Envío programado, metadata/tags | IMPLEMENTED_VERIFIED | `sendAt`, `tags`, `metadata`, `messaging.audit.mjs` |
| C08 | Plantillas con escape e interpolación validada | IMPLEMENTED_VERIFIED | suite producto |
| C09 | Plantillas versionadas y preview | IMPLEMENTED_VERIFIED | versiones y previsualización, `messaging.audit.mjs` |
| C10 | MX múltiple, 4xx/5xx, null MX, timeouts, límites | IMPLEMENTED_VERIFIED | v3 transport.audit |
| C11 | STARTTLS y TLS obligatorio configurable | IMPLEMENTED_VERIFIED | test/postry.test.js |
| C12 | MTA-STS / DANE | PARTIAL | MTA-STS en entrega directa (`mta-sts.audit.mjs`), sin probar contra dominios reales; sin DANE ni TLSRPT |
| C13 | DKIM, SPF, DMARC, alineación | IMPLEMENTED_VERIFIED | dkim/domain-auth audits + mailauth |
| C14 | Rotación de claves DKIM por selector | PARTIAL | selector configurable; sin gestión |
| C15 | ARC | NOT_IMPLEMENTED | - |
| C16 | DSN/rebotes autenticados | IMPLEMENTED_VERIFIED | delivery.audit |
| C17 | Complaints y lista de supresión | PARTIAL | lista de supresión y alta por rechazo `RCPT`/DSN 5.1.x; quejas solo a mano, sin ARF |
| C18 | Estados queued, processing, accepted_by_remote, deferred, bounced, failed, delivery_uncertain | IMPLEMENTED_VERIFIED | delivery.audit |
| C19 | Estados scheduled y cancelled; cancelación | IMPLEMENTED_VERIFIED | `scheduled`, `cancelled` y `cancel`, `messaging.audit.mjs` |
| C20 | Reintentos con backoff, jitter, ventana máxima | IMPLEMENTED_VERIFIED | delivery.js; delivery.audit |
| C21 | DLQ y replay auditado | IMPLEMENTED_VERIFIED | estados fallidos, `replay` y registro de quién lo pidió en la auditoría (`operations.audit.mjs`) |
| C22 | Cuotas por proyecto, tamaño, destinatarios y tasa | PARTIAL | sin cuota por cuenta/dominio ni concurrencia saliente |
| C23 | Receptor sin relay, 250 tras persistir, límites | IMPLEMENTED_VERIFIED | suite y v3 audit |
| C24 | Submission autenticado 587/465 | IMPLEMENTED_VERIFIED | `listenSubmission`: AUTH solo sobre TLS y remitente limitado (`submission.audit.mjs`) |
| C25 | Gestión de postmaster/abuse | IMPLEMENTED_VERIFIED | se aceptan en dominios verificados con buzón (`inbound-rules.audit.mjs`) |
| C26 | Bandeja: MIME original, hilos, paginación | IMPLEMENTED_VERIFIED | contract.audit |
| C27 | Leído, folders/labels, búsqueda, respuesta/reenvío | IMPLEMENTED_VERIFIED | `listMailboxMessages` con filtros, `updateInboundMessage`, `replyToMessage`, `forwardMessage` (`mailbox-reading.audit.mjs`) |
| C28 | Catch-all opt-in | IMPLEMENTED_VERIFIED | `setDomainRouting`, desactivado por defecto (`inbound-rules.audit.mjs`) |
| C29 | Cuarentena con liberación auditada | IMPLEMENTED_VERIFIED | `releaseMessage`, queda en la auditoría (`inbound-rules.audit.mjs`) |
| C30 | Drafts | IMPLEMENTED_VERIFIED | contract.audit |

## §5 Proveedores

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| P01 | Gmail API con OAuth2/PKCE, historyId, watch | PARTIAL | OAuth2/PKCE y envío (`connections.audit.mjs`, simulador); sin historyId ni watch |
| P02 | Microsoft Graph: sendMail, delta, subscriptions | PARTIAL | OAuth2/PKCE y `sendMail` MIME (simulador); sin delta ni suscripciones |
| P03 | SMTP genérico con TLS verificado y credenciales | IMPLEMENTED_NOT_VERIFIED | conexión SMTP por proyecto con TLS verificado, PLAIN o XOAUTH2 y bloqueo de destinos privados (`smtp-connections.audit.mjs`); sin servidores reales |
| P04 | IMAP cliente | IMPLEMENTED_NOT_VERIFIED | TLS verificado, XOAUTH2, solo lectura, sincronización incremental deduplicada (`imap-connections.audit.mjs`, simulador; comprobación manual con Dovecot); sin proveedores reales |
| P05 | Tokens cifrados, refresh y revocación | IMPLEMENTED_NOT_VERIFIED | OAuth2 con PKCE, tokens cifrados, refresh y revocación (`connections.audit.mjs`, simulador); sin cuentas reales |
| P06 | Dedupe, sync incremental, 401/403/429/Retry-After | PARTIAL | IMAP incremental y deduplicado; 401/403/429 y Retry-After en el envío por API; sin sincronización por API de Gmail o Graph |
| P07 | Contrato de forma de adaptadores | IMPLEMENTED_VERIFIED | suite producto (solo nombres de métodos) |

## §5 API, SDK, webhooks y ejemplos

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| I01 | REST /api/v1 con errores estructurados, request ID, cursor | IMPLEMENTED_VERIFIED | v3 gaps.audit; V6 verification.audit |
| I02 | OpenAPI 3.1 generado/validado | PARTIAL | escrito a mano; se prueba que cada operación existe |
| I03 | /domains, /mailboxes, /aliases, /messages, /drafts, /threads, /templates, /events, /health | IMPLEMENTED_VERIFIED | v3 gaps.audit |
| I04 | /messages/:id, /messages/:id/events, /providers, /webhooks, /deliveries, /keys, /audit, /ready, /metrics | IMPLEMENTED_VERIFIED | rutas de mensajes, proveedores, webhooks, entregas, claves, auditoría, ready y metrics (`operations.audit.mjs`, `webhooks.audit.mjs`) |
| I05 | Webhooks HMAC con timestamp, event ID, anti-replay, reintentos | IMPLEMENTED_VERIFIED | webhook.js; v3 audit |
| I06 | Webhooks HTTPS externos, rotación de secreto, DLQ, bloqueo SSRF, varios destinos | IMPLEMENTED_VERIFIED | `src/webhook.ts`, `audit/v6/tests/webhooks.audit.mjs`; probado solo contra receptores locales |
| I07 | Ejemplo Node embebido / SDK | IMPLEMENTED_VERIFIED | clean-install |
| I08 | Ejemplos Express/Hono, curl, Laravel/Symfony, Spring Boot | NOT_IMPLEMENTED | - |
| I09 | Configuraciones de ejemplo local, native, connected, enterprise; tutorial sin contenedores | PARTIAL | README |
| I10 | Dashboard claro/oscuro, accesible, responsive, completo | PARTIAL | sin verificación visual ni de accesibilidad |

## §6 Seguridad

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| G01 | Threat model STRIDE, activos, riesgos, propietarios | PARTIAL | sin propietarios ni criterios de aceptación |
| G02 | Deny by default, scopes y aislamiento por tenant | IMPLEMENTED_VERIFIED | v2/v3/v5 audit |
| G03 | RBAC/ABAC y separación administrador/usuario | IMPLEMENTED_VERIFIED | un `member` solo opera sus buzones; todo lo demás responde 403 (`users.audit.mjs`) |
| G04 | API keys: aleatorias, hash, expiración, rotación, revocación | IMPLEMENTED_VERIFIED | access.audit |
| G05 | Allowlists por clave | IMPLEMENTED_VERIFIED | `allowedSenders` y `allowedIps` por clave (`audit-limits.audit.mjs`) |
| G06 | AEAD con AAD por registro y rotación | IMPLEMENTED_VERIFIED | contract.audit |
| G07 | Envelope encryption y cifrado siempre en producción | PARTIAL | optativo; clave del integrador |
| G08 | Fuerza bruta y abuso por cuenta/IP en API | IMPLEMENTED_VERIFIED | límite por cuenta en el inicio de sesión y por IP en la API (`users.audit.mjs`) |
| G09 | Validación, SQL parametrizado, CRLF, smuggling, CSP | IMPLEMENTED_VERIFIED | v1-v3 audit |
| G10 | SSRF con IP fijada y excepción administrativa | IMPLEMENTED_VERIFIED | v3 transport.audit |
| G11 | Adjuntos: límites, nombres, scanner, content-disposition | PARTIAL | límites, nombre validado y `Content-Disposition: attachment`; sin scanner |
| G12 | Puertos Scanner/SpamClassifier con estado not_scanned | IMPLEMENTED_VERIFIED | opción `scanner`, un solo puerto para ambos; sin motor incluido (`inbound-rules.audit.mjs`) |
| G13 | Auditoría de uso y administración | IMPLEMENTED_VERIFIED | `listAuditEvents`: acciones, lecturas de contenido y rechazos (`audit-limits.audit.mjs`) |
| G14 | Exportación, borrado y retención por tenant | PARTIAL | exportación por proyecto (`export-backup.audit.mjs`) y purge manual; sin retención programada |
| G15 | Backups consistentes y cifrados, restore drill, RPO/RTO | PARTIAL | backup SQLite cifrado y restauración probada (`export-backup.audit.mjs`); sin RPO/RTO ni backup remoto |
| G16 | Health/readiness, shutdown ordenado, límites | IMPLEMENTED_VERIFIED | `/health`, `/ready`, cierre ordenado y límites (`operations.audit.mjs`) |
| G17 | Lockfile, licencias, npm audit, SBOM, secretos, SAST | IMPLEMENTED_VERIFIED | V5 evidence |
| G18 | CodeQL y CI con permisos mínimos | IMPLEMENTED_NOT_VERIFIED | configurado; no ejecutado sobre el candidato |
| G19 | Provenance/firma de artefactos | NOT_IMPLEMENTED | - |
| G20 | ISO 27001: SoA preliminar, responsables, continuidad, proveedores | PARTIAL | matriz de controles sin responsables |
| G21 | ISO 5055: medición de los cuatro factores | PARTIAL | complejidad y duplicación como proxy |

## §7 Pruebas y §9 documentos

| ID | Requisito | Estado | Evidencia o hueco |
|---|---|---|---|
| Q01 | Unit, integración, contrato SQLite/PostgreSQL, E2E tarball | IMPLEMENTED_VERIFIED | V5 TEST_RESULTS |
| Q02 | Contratos Redis y S3 | PARTIAL | S3 solo fixture; Redis no existe |
| Q03 | Fuzzing, negativas, resiliencia | IMPLEMENTED_VERIFIED | resilience.audit |
| Q04 | Cobertura >= 80 % líneas y >= 90 % ramas críticas | NOT_IMPLEMENTED | no se mide |
| Q05 | Latencia, memoria y disco; SLO | PARTIAL | solo throughput |
| Q06 | Pipeline con format check y build | PARTIAL | sin format check ni build |
| Q07 | E2E de dashboard con Playwright | NOT_IMPLEMENTED | - |
| Q08 | Documentos listados en §9 | IMPLEMENTED_VERIFIED | todos existen; contenido revisado en V5 |
| Q09 | Guía de upgrade y checklist de publicación | PARTIAL | NPM_RELEASE y CHANGELOG |
| Q10 | Licencia decidida por el propietario | PARTIAL | borrador; pendiente legal |
