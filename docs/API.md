# API REST v1 (implementación inicial)

## Diagnóstico DNS de dominio

`postry domain-check <dominio>` consulta explícitamente registros MX, SPF y DMARC en DNS y muestra presencia, ausencia o error temporal. Se pueden indicar selectores DKIM con `--dkim-selector SELECTOR` (repetible). No escucha puertos ni envía correo. La comprobación solo mira presencia de registros; no valida claves, políticas completas ni demuestra aceptación SMTP o entrega.

Solo se escucha en loopback y no usa TLS local. La clave se envía como `Authorization: Bearer …`.

| Método y ruta | Acceso | Respuesta |
|---|---|---|
| `GET /api/v1/health` | pública en loopback | `{ "status": "ok", "mode": "local" }` |
| `POST /api/v1/messages` | API key | 202 con `{ id, status: "queued", duplicate }` |
| `GET /api/v1/messages?limit=50` | API key | `{ data: [...] }`, límite 1–100 |
| `POST /api/v1/mailboxes` | API key | 201 con mailbox del proyecto de la clave |
| `GET /api/v1/mailboxes/:id/messages?limit=50` | API key | mensajes MIME parseados del buzón dentro del proyecto de la clave |
| `GET /api/v1/mailboxes?limit=50` | API key | lista de mailboxes del proyecto de la clave |
| `GET /api/v1/queue` | API key | conteos por estado para el proyecto de la clave |
| `GET /api/v1/events?limit=50` | API key | eventos de entrega/recepción del proyecto de la clave |
| `POST /api/v1/drafts` | API key | crea o actualiza draft persistente |
| `GET /api/v1/drafts?limit=50` | API key | lista drafts del proyecto |
| `POST /api/v1/drafts/:id/send` | API key | encola el draft completo; acepta `Idempotency-Key` |
| `POST /api/v1/templates` | API key | crea o actualiza plantilla por nombre |
| `POST /api/v1/templates/:name/render` | API key | renderiza `{ "variables": { ... } }` con escape HTML |
| `POST /api/v1/mailboxes/:id/aliases` | API key | crea alias entrante que apunta al mailbox |
| `GET /api/v1/mailboxes/:id/threads?limit=50` | API key | agrupa mensajes entrantes por referencias MIME |

Send acepta `from`, `to`, `subject`, `text` o `html`, y `idempotencyKey`. También acepta `Idempotency-Key`. Límite actual: 1 MiB por contenido, 100 destinatarios. Conflicto 409 si la misma clave idempotente se reutiliza con payload distinto. Los errores usan `{ error: { code, message }, requestId }`.

La respuesta significa que el mensaje y el job se confirmaron en SQLite. Sin `smtpTransport`, el worker local captura como `captured_local`. Con `smtpTransport.direct: true`, el transporte propio resuelve MX; `accepted_by_smtp` significa que el MX remoto aceptó el mensaje, no que llegó a inbox.

## Funciones locales de buzón (API de motor)

Las mismas funciones también están disponibles desde `Postry` directamente:

- `saveDraft({ apiKey, id?, from, to?, subject?, text?, html? })` crea o actualiza un draft dentro del proyecto de la clave.
- `listDrafts({ apiKey, limit? })`, `getDraft({ apiKey, id })` y `sendDraft({ apiKey, id, idempotencyKey? })` consultan o envían drafts. Enviar requiere destinatario y cuerpo; el draft se elimina después de encolar el mensaje.
- `saveTemplate({ apiKey, name, subject, text?, html? })` guarda por proyecto. `renderTemplate({ apiKey, name, variables })` interpola `{{variable}}` y escapa el resultado HTML.
- `createAlias({ apiKey, mailboxId, address })` crea una ruta entrante hacia un mailbox del mismo proyecto. `listThreads({ apiKey, mailboxId, limit? })` agrupa MIME entrante por referencias disponibles.

Los wrappers correspondientes están disponibles en `PostryClient` como `saveDraft`, `listDrafts`, `sendDraft`, `saveTemplate`, `renderTemplate`, `createMailboxAlias` y `listThreads`. Los contratos OAuth/SMTP/IMAP están en `src/provider-adapters.js`; hoy solo validan la forma de un adaptador y no implementan sincronización contra proveedores.

## Backup SQLite

La API del motor ofrece `await postry.backup({ destination })`, que devuelve la ruta, el tamaño y el SHA-256 de una instantánea consistente. `await Postry.restore({ backupPath, dataDir })` valida el archivo y lo abre en un directorio de destino vacío. Ver [BACKUP_RESTORE.md](BACKUP_RESTORE.md) para límites operativos.

Los adaptadores `PostgresStore`, `PostgresQueue` y `S3ObjectStore` están documentados en [SCALE_PROFILE.md](SCALE_PROFILE.md). `PostgresStore` es un backend separado; Postry no cambia automáticamente la persistencia de la fachada SQLite a PostgreSQL.

`PostgresStore.listenApi({ host, port })` ofrece rutas compatibles con los endpoints de mensajes, mailboxes, drafts, templates, aliases, threads, events y queue; se puede consumir con `PostryClient`. `PostgresStore.listenSmtp()` limita la recepción a loopback. El CLI permite seleccionar PostgreSQL con `--backend postgres` y `POSTRY_DATABASE_URL`.

El contrato OpenAPI 3.1 está en [openapi.yaml](openapi.yaml). `PostryClient.listMailboxes({ limit })` y `listMailboxMessages(mailboxId, { limit })` son parte del SDK JavaScript. El dashboard optativo se sirve desde `/dashboard` por el listener local; su API key se conserva solo en memoria y el render usa `textContent` para el contenido de mensajes.

El receptor SMTP se inicia solo por llamada explícita a `listenSmtp()`. En la fachada SQLite puede anunciar STARTTLS si recibe `key` y `cert`; una instancia pública requiere `allowPublicSmtp: true`, TLS, validadores SPF/DMARC y RCPT limitado a mailboxes configurados. `250` se responde después del commit del MIME entrante. La fachada SQLite persiste cola y eventos en SQLite; `PostgresStore` conserva esos datos en PostgreSQL. `GET /api/v1/events` deriva tenant/proyecto de la API key. Los webhooks de la fachada SQLite son loopback, HMAC y scoped al proyecto.
