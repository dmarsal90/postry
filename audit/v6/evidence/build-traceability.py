# Generates REQUIREMENTS_TRACEABILITY.md from the rows below. Source: POSTRY_PROMPT_MAESTRO_CODEX.md (sections 3-10).
# States: V = IMPLEMENTED_VERIFIED, U = IMPLEMENTED_NOT_VERIFIED, P = PARTIAL, N = NOT_IMPLEMENTED.
import collections, hashlib, pathlib
root = pathlib.Path(__file__).resolve().parents[3]
STATE = {'V': 'IMPLEMENTED_VERIFIED', 'U': 'IMPLEMENTED_NOT_VERIFIED', 'P': 'PARTIAL', 'N': 'NOT_IMPLEMENTED'}
S = {}
def section(title, rows):
    S[title] = [line.split('|') for line in rows.strip().split('\n')]

section('§3 Modos y distribución', '''
M01|Paquete npm `postry` embebible, sin servicios externos|V|evidence V5 clean-install
M02|Monorepo con workspaces y paquetes optativos|P|paquete único por decisión (ADR 0004); sin workspaces
M03|API embedded sin listeners implícitos, close idempotente|V|test/postry.test.js; architecture.audit
M04|Standalone: REST, receptor SMTP y worker por CLI|P|`postry start` solo captura local; no configura entrega
M05|Docker opcional para standalone|N|no hay Dockerfile
M06|CLI init, doctor, start, keys, version|V|clean-install; access.audit
M07|CLI stop, config validate, migrate, backup, restore, domains, mailboxes, queue, health|N|solo existe domain-check; backup y restore son API
M08|SDK HTTP tipado sin secretos en navegador|U|client.js + types; sin errores tipados ni reintentos
M09|Cliente de buzón con token de usuario separado|V|token de usuario limitado a sus buzones; `PostryClient.signIn` (`users.audit.mjs`)
M10|Dashboard opcional|P|buzones y cola de solo lectura
M11|Modo local/sandbox|V|suite y clean-install
M12|Modo native (MX directo y recepción pública)|P|existe vía `smtpTransport`/`allowPublicSmtp`; sin `mode`; sin infraestructura real
M13|Modo connected (Gmail, Graph, SMTP/IMAP)|P|autorización, envío por Gmail API y Graph, SMTP por conexión y recepción IMAP (simuladores y Dovecot local); sin cuentas reales ni sincronización por API de Gmail o Graph
M14|SMTP saliente por relé externo autenticado|V|v6 verification.audit
M15|Modo hybrid con políticas de enrutamiento|P|enrutado por remitente entre cuenta conectada y SMTP/captura; sin políticas por dominio
M16|Configuración `mode/database/queue/storage` con esquema validado|P|esquema validado (`config.audit.mjs`); solo modo local y drivers sqlite/local; PostgreSQL por `PostgresStore`
M17|`.env.example` y precedencia documentada|N|no existe
M18|SQLite por defecto, WAL, foreign keys, busy timeout, migraciones|V|sqlite-schema.js; upgrade-history
M19|Cola persistente con leases, backpressure y recuperación|V|resilience.audit
M20|Ficheros binarios fuera de la base con checksum y GC|P|adjuntos de salida fuera de la base con SHA-256, borrados en `purge` (`messaging.audit.mjs`); sin barrido de huérfanos; el MIME entrante sigue en la base
M21|PostgreSQL opcional|V|contract.audit
M22|Redis/BullMQ opcional|N|-
M23|S3/R2/MinIO opcional|P|S3ObjectStore suelto, no conectado; solo fixture
''')
section('§4 Arquitectura y datos', '''
A01|Hexagonal/DDD: dominio independiente|P|rules/access puros; fachadas mezclan aplicación y SQL
A02|TypeScript estricto|P|todo `src/` en strict; las filas de base de datos siguen siendo `any`
A03|Repositorios/puertos para ambos motores|V|puertos por responsabilidad y módulos por backend (ADR 0003), `parity.audit.mjs`
A04|Contratos MailTransport, MailReceiver, MailboxSync, *Repository, JobQueue, BlobStorage, SecretStore, AuditSink|P|puertos de `MailStore` y `BlobStore`; faltan los de proveedores, secretos, sincronización y auditoría
A05|Framework HTTP (Hono) y esquemas (Zod) o equivalente|V|equivalente justificado: `node:http` y validación central (ADR 0004)
A06|ORM (Drizzle) o alternativa justificada por ADR|V|SQL directo justificado (ADR 0004)
A07|Modelo: tenants, projects, API keys, dominios, mailboxes, alias, mensajes, destinatarios, hilos, outbox, eventos|V|DATA_SCHEMA; contract.audit
A08|Modelo: users, memberships, roles/permissions|V|usuarios, pertenencias y roles `admin`/`member`; los permisos se derivan del rol (`users.audit.mjs`)
A09|Modelo: identidades remitentes, folders/labels, attachments, inbound routes, provider connections, sync cursors, suppressions, quarantines, audit events, key versions|N|`quarantined` es solo un estado por DMARC
''')
section('§5 Correo y entrega', '''
C01|Dominios con prueba DNS y revalidación|V|v2/v3 audit
C02|Buzones y alias|V|contract.audit
C03|Reglas de recepción|V|`createRule`: filtros por remitente y asunto (`inbound-rules.audit.mjs`)
C04|Envío from, to, asunto, texto, HTML, idempotency key|V|contract.audit
C05|cc, bcc, replyTo, headers permitidos|V|`messaging.audit.mjs`, ambos backends
C06|Adjuntos en envío y lectura|V|envío y lectura (enviados y recibidos), `messaging.audit.mjs`; drafts sin adjuntos
C07|Envío programado, metadata/tags|V|`sendAt`, `tags`, `metadata`, `messaging.audit.mjs`
C08|Plantillas con escape e interpolación validada|V|suite producto
C09|Plantillas versionadas y preview|V|versiones y previsualización, `messaging.audit.mjs`
C10|MX múltiple, 4xx/5xx, null MX, timeouts, límites|V|v3 transport.audit
C11|STARTTLS y TLS obligatorio configurable|V|test/postry.test.js
C12|MTA-STS / DANE|N|-
C13|DKIM, SPF, DMARC, alineación|V|dkim/domain-auth audits + mailauth
C14|Rotación de claves DKIM por selector|P|selector configurable; sin gestión
C15|ARC|N|-
C16|DSN/rebotes autenticados|V|delivery.audit
C17|Complaints y lista de supresión|P|lista de supresión y alta por rechazo `RCPT`/DSN 5.1.x; quejas solo a mano, sin ARF
C18|Estados queued, processing, accepted_by_remote, deferred, bounced, failed, delivery_uncertain|V|delivery.audit
C19|Estados scheduled y cancelled; cancelación|V|`scheduled`, `cancelled` y `cancel`, `messaging.audit.mjs`
C20|Reintentos con backoff, jitter, ventana máxima|V|delivery.js; delivery.audit
C21|DLQ y replay auditado|P|`replay` con evento; no registra quién lo pidió
C22|Cuotas por proyecto, tamaño, destinatarios y tasa|P|sin cuota por cuenta/dominio ni concurrencia saliente
C23|Receptor sin relay, 250 tras persistir, límites|V|suite y v3 audit
C24|Submission autenticado 587/465|V|`listenSubmission`: AUTH solo sobre TLS y remitente limitado (`submission.audit.mjs`)
C25|Gestión de postmaster/abuse|V|se aceptan en dominios verificados con buzón (`inbound-rules.audit.mjs`)
C26|Bandeja: MIME original, hilos, paginación|V|contract.audit
C27|Leído, folders/labels, búsqueda, respuesta/reenvío|V|`listMailboxMessages` con filtros, `updateInboundMessage`, `replyToMessage`, `forwardMessage` (`mailbox-reading.audit.mjs`)
C28|Catch-all opt-in|V|`setDomainRouting`, desactivado por defecto (`inbound-rules.audit.mjs`)
C29|Cuarentena con liberación auditada|V|`releaseMessage`, queda en la auditoría (`inbound-rules.audit.mjs`)
C30|Drafts|V|contract.audit
''')
section('§5 Proveedores', '''
P01|Gmail API con OAuth2/PKCE, historyId, watch|P|OAuth2/PKCE y envío (`connections.audit.mjs`, simulador); sin historyId ni watch
P02|Microsoft Graph: sendMail, delta, subscriptions|P|OAuth2/PKCE y `sendMail` MIME (simulador); sin delta ni suscripciones
P03|SMTP genérico con TLS verificado y credenciales|U|conexión SMTP por proyecto con TLS verificado, PLAIN o XOAUTH2 y bloqueo de destinos privados (`smtp-connections.audit.mjs`); sin servidores reales
P04|IMAP cliente|U|TLS verificado, XOAUTH2, solo lectura, sincronización incremental deduplicada (`imap-connections.audit.mjs`, simulador; comprobación manual con Dovecot); sin proveedores reales
P05|Tokens cifrados, refresh y revocación|U|OAuth2 con PKCE, tokens cifrados, refresh y revocación (`connections.audit.mjs`, simulador); sin cuentas reales
P06|Dedupe, sync incremental, 401/403/429/Retry-After|P|IMAP incremental y deduplicado; 401/403/429 y Retry-After en el envío por API; sin sincronización por API de Gmail o Graph
P07|Contrato de forma de adaptadores|V|suite producto (solo nombres de métodos)
''')
section('§5 API, SDK, webhooks y ejemplos', '''
I01|REST /api/v1 con errores estructurados, request ID, cursor|V|v3 gaps.audit; V6 verification.audit
I02|OpenAPI 3.1 generado/validado|P|escrito a mano; se prueba que cada operación existe
I03|/domains, /mailboxes, /aliases, /messages, /drafts, /threads, /templates, /events, /health|V|v3 gaps.audit
I04|/messages/:id, /messages/:id/events, /providers, /webhooks, /deliveries, /keys, /audit, /ready, /metrics|N|getMessage no tiene ruta
I05|Webhooks HMAC con timestamp, event ID, anti-replay, reintentos|V|webhook.js; v3 audit
I06|Webhooks HTTPS externos, rotación de secreto, DLQ, bloqueo SSRF, varios destinos|P|un destino loopback por proceso
I07|Ejemplo Node embebido / SDK|V|clean-install
I08|Ejemplos Express/Hono, curl, Laravel/Symfony, Spring Boot|N|-
I09|Configuraciones de ejemplo local, native, connected, enterprise; tutorial sin contenedores|P|README
I10|Dashboard claro/oscuro, accesible, responsive, completo|P|sin verificación visual ni de accesibilidad
''')
section('§6 Seguridad', '''
G01|Threat model STRIDE, activos, riesgos, propietarios|P|sin propietarios ni criterios de aceptación
G02|Deny by default, scopes y aislamiento por tenant|V|v2/v3/v5 audit
G03|RBAC/ABAC y separación administrador/usuario|V|un `member` solo opera sus buzones; todo lo demás responde 403 (`users.audit.mjs`)
G04|API keys: aleatorias, hash, expiración, rotación, revocación|V|access.audit
G05|Allowlists por clave|V|`allowedSenders` y `allowedIps` por clave (`audit-limits.audit.mjs`)
G06|AEAD con AAD por registro y rotación|V|contract.audit
G07|Envelope encryption y cifrado siempre en producción|P|optativo; clave del integrador
G08|Fuerza bruta y abuso por cuenta/IP en API|V|límite por cuenta en el inicio de sesión y por IP en la API (`users.audit.mjs`)
G09|Validación, SQL parametrizado, CRLF, smuggling, CSP|V|v1-v3 audit
G10|SSRF con IP fijada y excepción administrativa|V|v3 transport.audit
G11|Adjuntos: límites, nombres, scanner, content-disposition|P|límites, nombre validado y `Content-Disposition: attachment`; sin scanner
G12|Puertos Scanner/SpamClassifier con estado not_scanned|V|opción `scanner`, un solo puerto para ambos; sin motor incluido (`inbound-rules.audit.mjs`)
G13|Auditoría de uso y administración|V|`listAuditEvents`: acciones, lecturas de contenido y rechazos (`audit-limits.audit.mjs`)
G14|Exportación, borrado y retención por tenant|P|purge manual; sin exportación
G15|Backups consistentes y cifrados, restore drill, RPO/RTO|P|backup SQLite con checksum; sin cifrado ni RPO
G16|Health/readiness, shutdown ordenado, límites|P|sin readiness
G17|Lockfile, licencias, npm audit, SBOM, secretos, SAST|V|V5 evidence
G18|CodeQL y CI con permisos mínimos|U|configurado; no ejecutado sobre el candidato
G19|Provenance/firma de artefactos|N|-
G20|ISO 27001: SoA preliminar, responsables, continuidad, proveedores|P|matriz de controles sin responsables
G21|ISO 5055: medición de los cuatro factores|P|complejidad y duplicación como proxy
''')
section('§7 Pruebas y §9 documentos', '''
Q01|Unit, integración, contrato SQLite/PostgreSQL, E2E tarball|V|V5 TEST_RESULTS
Q02|Contratos Redis y S3|P|S3 solo fixture; Redis no existe
Q03|Fuzzing, negativas, resiliencia|V|resilience.audit
Q04|Cobertura >= 80 % líneas y >= 90 % ramas críticas|N|no se mide
Q05|Latencia, memoria y disco; SLO|P|solo throughput
Q06|Pipeline con format check y build|P|sin format check ni build
Q07|E2E de dashboard con Playwright|N|-
Q08|Documentos listados en §9|V|todos existen; contenido revisado en V5
Q09|Guía de upgrade y checklist de publicación|P|NPM_RELEASE y CHANGELOG
Q10|Licencia decidida por el propietario|P|borrador; pendiente legal
''')

rows = [(title, *row) for title, items in S.items() for row in items]
count = collections.Counter(row[3] for row in rows)
brief = pathlib.Path.home() / 'Downloads/POSTRY_PROMPT_MAESTRO_CODEX.md'
digest = hashlib.sha256(brief.read_bytes()).hexdigest() if brief.exists() else 'not available on this machine'
out = ['# Trazabilidad de requisitos (V6, línea base)', '',
 f'Fuente: `POSTRY_PROMPT_MAESTRO_CODEX.md` (sha256 `{digest}`), contrastado con el código de `237e856`, no con la documentación. Los identificadores M/A/C/P/I/G/Q son de esta matriz.', '',
 '`IMPLEMENTED_VERIFIED` significa probado en local; nunca contra Internet ni proveedores reales.', '',
 '| Estado | Requisitos |', '|---|---|', *[f'| {name} | {count[key]} |' for key, name in STATE.items()], f'| Total | {len(rows)} |', '']
for title, items in S.items():
    out += [f'## {title}', '', '| ID | Requisito | Estado | Evidencia o hueco |', '|---|---|---|---|', *[f'| {i} | {r} | {STATE[s]} | {e} |' for i, r, s, e in items], '']
assert len({row[1] for row in rows}) == len(rows)
(root / 'audit/v6/REQUIREMENTS_TRACEABILITY.md').write_text('\n'.join(out))
print(len(rows), {STATE[k]: v for k, v in count.items()})
