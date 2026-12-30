# API REST v1 (implementación inicial)

## Diagnóstico DNS de dominio

`postry domain-check <dominio>` consulta explícitamente registros MX, SPF y DMARC en DNS y muestra presencia, ausencia o error temporal. Se pueden indicar selectores DKIM con `--dkim-selector SELECTOR` (repetible). No escucha puertos ni envía correo. La comprobación solo mira presencia de registros; no valida claves, políticas completas ni demuestra aceptación SMTP o entrega.

Solo se escucha en loopback y no usa TLS local. La clave se envía como `Authorization: Bearer …`.

| Método y ruta | Acceso | Respuesta |
|---|---|---|
| `GET /api/v1/health` | pública en loopback | `{ "status": "ok", "mode": "local" }` |
| `POST /api/v1/domains` | API key | registra el dominio y devuelve el desafío TXT de una sola vez |
| `POST /api/v1/domains/:domain/verify` | API key | 200 si DNS prueba control; 403 si falta/no coincide el TXT; 503 ante fallo temporal DNS |
| `GET /api/v1/domains` | API key | dominios y estado del proyecto autenticado |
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
| `POST /api/v1/messages/:id/resolve` | `send` | `{ "action": "accepted" \| "bounced" \| "retry" }` sobre una entrega incierta |
| `DELETE /api/v1/{mailboxes,aliases,domains,templates}/:id` | `manage` | elimina el recurso del proyecto |
| `DELETE /api/v1/drafts/:id` | `send` | elimina el draft |
| `POST /api/v1/purge` | `manage` | `{ "before": ISO }` borra correo saliente finalizado, entrante y eventos anteriores |

Los listados aceptan `before=<ISO>` y `beforeId=<id>` para paginar hacia atrás: usa el `createdAt` (en drafts, `updatedAt`) y el `id` del último elemento. Sin `beforeId`, los elementos con la misma marca de tiempo se omiten.

## Destinatarios y cabeceras

`send` y los drafts aceptan `cc`, `bcc`, `replyTo` y `headers`. `bcc` se entrega pero nunca se escribe en el mensaje. `to` necesita al menos una dirección y `to`+`cc`+`bcc` suman como máximo 100. En `headers` solo se admiten `X-*` (salvo `X-Postry-*`), `List-Id`, `List-Unsubscribe`, `List-Unsubscribe-Post`, `In-Reply-To` y `References`, en ASCII imprimible.

## Envío programado y cancelación

`sendAt` (ISO 8601, hasta un año) deja el mensaje en `scheduled` hasta esa hora; una hora pasada se envía ya. `cancel({ apiKey, id })` o `POST /api/v1/messages/{id}/cancel` lo pasa a `cancelled` solo si ningún worker ha empezado a entregarlo (409 en caso contrario). `tags` (hasta 10) y `metadata` (hasta 20 claves de texto) se guardan y se devuelven, pero no viajan en el correo.

## Supresiones y replay

Cada proyecto tiene una lista de direcciones a las que no se envía: `addSuppression`/`listSuppressions`/`removeSuppression` o `/api/v1/suppressions`. Enviar a una dirección suprimida devuelve 422; si se suprime después de encolar, no se contacta. Se añaden solas cuando el servidor rechaza el destinatario en `RCPT` (550, 551, 553) o llega un DSN autenticado `5.1.x`. Las quejas (`complaint`) se registran a mano: no se procesan informes ARF.

`replay({ apiKey, id })` o `POST /api/v1/messages/{id}/replay` vuelve a encolar un mensaje `failed`, `bounced` o `partial_bounce`, solo hacia quien no lo recibió, y deja el evento `message.replayed` (sin identificar aún al operador). Los inciertos se resuelven con `resolve`.

## Plantillas versionadas

Cada `saveTemplate` crea una versión (se conservan las 50 últimas). `listTemplateVersions({ apiKey, name })` las devuelve y `renderTemplate({ ..., version })` previsualiza una concreta; sin `version` usa la vigente. Una plantilla anterior a este cambio no tiene historial hasta que se vuelve a guardar.

## Adjuntos

`send` acepta `attachments: [{ filename, contentType, content }]` (`content` en base64 o bytes): hasta 10 ficheros, 5 MiB cada uno y 10 MiB en total. Los drafts no los admiten. `listAttachments` y `getAttachment({ id, index })` leen los de un mensaje enviado o recibido (`GET /api/v1/messages/{id}/attachments[/{index}]`, contenido en base64).

Los bytes van fuera de la base de datos, cifrados si hay `encryption` y comprobados con SHA-256. SQLite los guarda en `<dataDir>/attachments`; `backup` los copia a `<destino>.attachments` y `restore` los recupera. PostgreSQL necesita `attachmentStore` accesible desde todos los workers (`S3ObjectStore` sirve). `purge` borra los ficheros; si el proceso cae entre el borrado de filas y el de ficheros quedan huérfanos. No se analizan en busca de malware.

## Configuración

```js
await Postry.create({ mode: 'local', dataDir: './postry-data', database: { driver: 'sqlite' }, queue: { driver: 'sqlite', maxPendingJobs: 1000 }, storage: { driver: 'local' } });
```

Todo es opcional y esos son los valores por defecto. Un nombre desconocido, un driver que no existe o un valor fuera de rango fallan antes de crear nada. Solo hay modo `local`, base y cola SQLite y almacén local; para PostgreSQL se usa `PostgresStore`, con `attachmentStore` si hay adjuntos.

Precedencia: en la API solo cuentan las opciones del código, no se leen variables de entorno. La CLI usa sus flags, el archivo de `--config` (ver [OPERATIONS](OPERATIONS.md#cli)), `POSTRY_API_KEY` en los comandos de operación y, con `--backend postgres`, `POSTRY_DATABASE_URL`. Las variables están listadas en `.env.example`.

## Cuentas de proveedor (OAuth2)

Modo conectado: autorizar una cuenta de Google o Microsoft y enviar con ella. Para leer correo está la [conexión IMAP](#recepción-por-imap); con Gmail API y Graph solo se envía, y esa parte solo se ha probado contra un proveedor simulado.

Necesitas tu propia app OAuth y cifrado activado (los tokens nunca se guardan en claro):

```js
await Postry.create({ encryption, oauth: { google: { clientId, clientSecret }, microsoft: { clientId, clientSecret, tenant: 'common' } } });
```

1. `startConnection({ apiKey, provider, redirectUri })` devuelve `authorizationUrl`. La `redirectUri` es de tu aplicación (https, o http en loopback) y debe estar registrada en el proveedor. Postry no abre ningún callback.
2. Tu aplicación recibe `code` y `state` y llama a `completeConnection({ apiKey, state, code })`. Cada autorización sirve una vez y caduca a los 10 minutos.
3. `listConnections`, `verifyConnection({ id })` (renueva el token si hace falta) y `removeConnection({ id })`.

Permisos pedidos: Google `gmail.send` y `gmail.metadata`; Microsoft `offline_access`, `User.Read` y `Mail.Send`. Si el proveedor rechaza el refresh token la conexión pasa a `revoked` y hay que autorizar de nuevo; un fallo temporal no la cambia. Al borrar, Google revoca el permiso completo de la app para esa cuenta (también para otros proyectos tuyos que la usen) y responde `revoked: true`; Microsoft no ofrece revocar un token, así que solo se borra en Postry y el permiso se retira desde la cuenta.

### Envío por la cuenta conectada

Conectar una cuenta no envía nada. Hay que activar además `providerSending: true`. Entonces, un mensaje cuyo `from` es la dirección de una cuenta activa del proyecto sale por Gmail API o Microsoft Graph, sin exigir verificación DNS del dominio; el resto sigue como antes (SMTP configurado o captura local). `getMessage` muestra la vía en `via`.

La vía se fija al aceptar el mensaje y nunca cambia a SMTP:

| Situación | Resultado |
|---|---|
| Aceptado por el proveedor | `accepted_by_smtp` (aceptado, no entregado) |
| 429, límite de cuota, 401, 503 o proveedor no alcanzable | se reintenta, respetando `Retry-After` |
| Otro 4xx | `bounced`, sin añadir a supresiones |
| Otro 5xx o sin respuesta | `delivery_uncertain`: no se repite sin `resolveDelivery` |
| Conexión borrada | `bounced` |
| Conexión revocada o `providerSending` desactivado | queda en cola hasta agotar la ventana de reintentos |

`bcc` se rechaza en las vías de Gmail API y Graph: el proveedor toma los destinatarios de las cabeceras y no se ha verificado que oculte esa. El proveedor firma el mensaje (no se aplica tu DKIM) y aplica sus propios límites de tamaño: Gmail documenta la subida simple que se usa aquí hasta 5 MB, así que un mensaje mayor (adjuntos grandes) puede acabar en `bounced`.

### Servidor SMTP propio

`addSmtpConnection({ apiKey, address, host, port = 587, secure, username = address, password | oauth2 })` añade un servidor del que ya tienes credenciales. Usa una contraseña de aplicación (`password`, AUTH PLAIN) u OAuth2 (`oauth2: { provider: 'google' | 'microsoft', refreshToken }`, XOAUTH2). El refresh token lo obtienes tú con el permiso SMTP (`https://mail.google.com/` o `https://outlook.office.com/SMTP.Send`) para el cliente configurado en `oauth`; Postry no solicita esos permisos.

- Solo TLS con certificado verificado: `tls` o `required-starttls`. `smtpConnections.ca` acepta una CA propia (reemplaza las raíces del sistema).
- Puertos 25, 465, 587 y 2525; las direcciones privadas o reservadas se rechazan al añadir y al enviar, y se conecta a la IP comprobada. `smtpConnections.allowPrivateHosts` es una decisión del operador que levanta ambos límites.
- Solo se guarda si el inicio de sesión funciona, y el secreto va cifrado.
- El envío requiere `providerSending: true`, sigue las reglas de la vía por remitente (nunca cambia a otra) y no lleva tu DKIM. Aquí `bcc` sí se admite. El remitente no requiere verificación DNS porque el correo sale por tu servidor, que decide qué direcciones acepta.

HTTP: `POST /api/v1/connections/smtp`, además de `GET`/`POST /api/v1/connections`, `POST /api/v1/connections/complete`, `POST /api/v1/connections/{id}/verify`, `DELETE /api/v1/connections/{id}`. Iniciar, completar, comprobar y borrar exigen `manage`.


## Recepción por IMAP

Copia en un buzón de Postry el correo nuevo de una carpeta IMAP. El servidor solo se lee (`EXAMINE` y `BODY.PEEK`): no se marca, mueve ni borra nada. Necesita cifrado activado y la dependencia opcional `imapflow`.

```js
const connection = await mail.addImapConnection({ apiKey, address: 'persona@example.com', host: 'imap.example.com',
  password: process.env.IMAP_APP_PASSWORD, mailboxId, folder: 'INBOX' });
await mail.syncConnection({ apiKey, id: connection.id, limit: 50 }); // { imported, duplicates, skipped, hasMore }
```

- Puertos 993 (TLS, predeterminado) y 143 (STARTTLS obligatorio). El certificado se verifica siempre y los destinos privados se bloquean. Las opciones de operador `smtpConnections` (`allowPrivateHosts`, `ca`) se aplican también a IMAP.
- En lugar de `password` admite `oauth2: { provider, refreshToken }` con tu propia app OAuth; a Microsoft se le pide `IMAP.AccessAsUser.All`, y el token de Google necesita `https://mail.google.com/`.
- La sincronización es manual: Postry no la programa. Cada llamada trae hasta `limit` mensajes (1–200), de más antiguo a más nuevo, empezando por **todo lo que ya haya en la carpeta**; repite mientras `hasMore` sea `true`.
- Un mensaje idéntico byte a byte no se guarda dos veces en el mismo buzón, aunque cambie `UIDVALIDITY`, se vuelva a crear la conexión o lo borres en Postry.
- `skipped` cuenta los mensajes de más de 10 MiB o ilegibles; quedan solo en el servidor. Con la cuota llena responde `stopped: 'mailbox_full'` y continúa desde ahí la próxima vez.
- El correo importado llega con `authResults: { source: 'imap' }`: Postry no comprueba SPF, DKIM ni DMARC ni aplica informes de entrega (DSN) de estos mensajes.
- Una conexión por cuenta: volver a añadirla sustituye la carpeta y el buzón. Una conexión IMAP no envía correo.
## Claves, permisos y límites

- Permisos: `read` (consultas), `send` (enviar, drafts, render, resolver), `manage` (dominios, mailboxes, alias, plantillas, borrado, retención, auditoría). Sin `scopes`, la clave recibe los tres. `expiresAt` se normaliza a UTC.
- `rotateApiKey({ tenantId, projectId, keyId })` emite un secreto nuevo con los mismos permisos y revoca el anterior. Desde CLI: `postry key create|rotate|revoke --project ID`; `create` y `rotate` escriben la clave en `--key-file`, un archivo nuevo.
- Límites por proyecto (opción `limits`, respuesta 429): `domains` 100, `mailboxes` 1000, `aliases` 5000, `drafts` 1000, `templates` 1000, `storedBytes` 1 GiB de MIME entrante (SMTP responde 452).
- SMTP: `maxConnectionsPerIp` (25 en SQLite, 10 en PostgreSQL) responde 421.

### Restricciones por clave

`createApiKey` admite `allowedSenders` (direcciones o `@dominio`) y `allowedIps` (direcciones o rangos CIDR); la CLI, `--allowed-senders` y `--allowed-ips`. Una clave con `allowedSenders` recibe 403 al enviar, enviar un borrador, reintentar o repetir un mensaje de otro remitente; guardar borradores no envía y no se comprueba. `allowedIps` solo se aplica en la API HTTP: quien usa la librería no tiene dirección de origen. La rotación conserva las restricciones.

La API HTTP responde 429 a una dirección tras 30 fallos de autenticación en un minuto (`listen({ maxAuthFailuresPerMinute })`, 0 lo desactiva). El contador es de cada proceso. Detrás de un proxy inverso todos los clientes comparten dirección: limita en el proxy.

## Buzones: leer, organizar y responder

Cada mensaje recibido tiene `read`, `folder` (`inbox` al llegar), `labels` y `headerFrom` (la cabecera From; `from` es el remitente del sobre).

- `listMailboxMessages({ apiKey, mailboxId, folder, label, unread, from, subject, since, until, limit, before, beforeId })`: `from` y `subject` buscan texto sin distinguir mayúsculas; `from` mira la cabecera From. No se busca en el cuerpo, que puede estar cifrado.
- `getInboundMessage`, `listFolders({ apiKey, mailboxId })` (total y no leídos por carpeta) y `updateInboundMessage({ apiKey, id, read, folder, labels })` (permiso `manage`; `labels` sustituye la lista).
- `replyToMessage({ apiKey, id, text, html, replyAll, from })` y `forwardMessage({ apiKey, id, to, text, from })` (permisos `read` y `send`) pasan por `send`: exigen dominio verificado y respetan restricciones de la clave, supresiones e idempotencia. Sin `from` se usa la dirección del buzón. El reenvío lleva el texto original citado y los adjuntos, no el HTML; en PostgreSQL necesita `attachmentStore` si hay adjuntos. Un mensaje en cuarentena no se responde ni se reenvía.

Las carpetas y etiquetas son texto libre de Postry y no se sincronizan con el servidor IMAP de origen. Los mensajes recibidos antes de esta versión quedan en `inbox` sin leer y su búsqueda por remitente usa el del sobre.

HTTP: `GET /api/v1/mailboxes/{id}/folders`, `GET` y `PATCH /api/v1/inbound/{id}`, `POST /api/v1/inbound/{id}/reply` y `/forward`.

## Recepción: reglas, catch-all y antivirus

- **Reglas** (`createRule`, `listRules`, `deleteRule`; permiso `manage` para cambiarlas): `from` o `subject` (contiene, sin distinguir mayúsculas) y una o varias de `folder`, `labels`, `read` o `quarantine`. Con `mailboxId` valen solo para ese buzón. Se aplican todas las que coincidan, de la más antigua a la más nueva: las etiquetas se suman, gana la última carpeta y ninguna regla levanta una cuarentena. `from` es la cabecera From, que se puede falsificar: no uses reglas para dar confianza a un remitente. Máximo 100 por proyecto (`limits.rules`). Afectan solo al correo que llega después.
- **Catch-all** (`setDomainRouting({ domain, catchAllMailboxId, postmasterMailboxId })`, `listDomainRouting`): desactivado por defecto y solo para dominios verificados por el proyecto. Cada llamada sustituye los dos valores; omitir uno lo borra. Activarlo hace que el dominio acepte cualquier dirección, incluido el spam dirigido a direcciones inventadas.
- **`postmaster` y `abuse`** se aceptan en todo dominio verificado que tenga buzón: van al buzón de postmaster, si no al catch-all y si no al buzón más antiguo del dominio. Si dos proyectos tienen verificado el mismo dominio, ni estas direcciones ni el catch-all se aceptan.
- **Cuarentena:** `releaseMessage({ apiKey, id })` (permiso `manage`, queda en la auditoría) acepta un mensaje retenido. Uno marcado como infectado no se puede liberar y sus adjuntos no se sirven.
- **Antivirus o antispam:** la opción `scanner: { scan(rawMime) }` devuelve `{ verdict: 'clean' | 'spam' | 'infected' }`. `spam` e `infected` van a cuarentena. Si falla, responde otra cosa o tarda más de 30 s, el correo no se guarda: SMTP responde con un error temporal y la sincronización IMAP falla. Sin `scanner`, los mensajes quedan como `not_scanned`; Postry no trae ningún motor.

HTTP: `GET|POST /api/v1/rules`, `DELETE /api/v1/rules/{id}`, `GET|POST /api/v1/domain-routing`, `POST /api/v1/inbound/{id}/release`.

## Usuarios, roles y tokens de usuario

El operador gestiona los usuarios desde la librería (como las claves): `createUser({ tenantId, email, name, password })`, `listUsers`, `deleteUser`, `setPassword`, `setMembership({ tenantId, projectId, userId, role })`, `setMailboxAccess({ …, mailboxIds })`, `createUserToken({ …, expiresAt })` y `revokeUserTokens`. No hay API HTTP ni CLI para administrarlos.

- **`admin`:** su token puede lo mismo que una clave del proyecto con todos los permisos.
- **`member`:** solo sus buzones asignados: listarlos, leer, buscar, marcar y organizar el correo, descargar adjuntos recibidos, responder, reenviar y enviar **desde las direcciones y alias de esos buzones**. Todo lo demás responde 403. No puede consultar el estado de lo enviado ni usar borradores o plantillas.
- El rol y los buzones se comprueban en cada petición. Quitar la pertenencia, cambiar la contraseña o borrar al usuario invalida sus tokens.
- **Tokens:** empiezan por `ptru_`, se guarda solo su digest. `createUserToken` caduca a los 30 días por defecto (máximo 365); una sesión de `signIn`, a las 12 horas.
- **Contraseñas (opcionales):** 12 a 200 caracteres, con los mínimos de OWASP: Argon2id (19 MiB, 2 pasadas) si Node lo ofrece (24.7 o superior), si no scrypt (N=2^17, r=8, p=1). Un hash se actualiza al iniciar sesión. **Un hash Argon2id no se puede verificar en Node 22:** si bajas de versión, hay que volver a fijar las contraseñas.
- **Límites:** 10 intentos fallidos por cuenta y minuto (429), además del límite por IP; cuatro verificaciones de contraseña a la vez. Quien conozca un correo puede provocar ese bloqueo temporal. Los contadores son de cada proceso. No hay segundo factor ni recuperación de contraseña.

HTTP: `POST /api/v1/sessions` (`projectId`, `email`, `password`; sin clave) y `DELETE /api/v1/sessions`. Cliente: `PostryClient.signIn(...)` y `signOut()`. La API solo escucha en loopback; si la publicas detrás de un proxy, exige HTTPS.

## Envío desde un cliente de correo (submission)

`listenSubmission({ host, port, key, cert, implicitTls })` abre un servidor de envío autenticado: con STARTTLS (puerto 587) o, con `implicitTls: true`, TLS desde el principio (465). El puerto lo eliges tú (por defecto, uno libre). Exige `key` y `cert`, escucha en loopback y una dirección pública necesita `allowPublicSmtp: true` (`PostgresStore` solo loopback).

- **Contraseña:** una clave con permiso `send` o un token de usuario. El nombre de usuario se ignora. Se respetan remitentes e IP permitidos; un `member` solo envía desde sus buzones.
- El mensaje pasa por `send`: dominio verificado, supresiones, límites, cola y auditoría. `From` debe ser una sola dirección igual a `MAIL FROM`, y al menos un destinatario debe figurar en `To`. Los destinatarios que no estén en `To` ni `Cc` van como copia oculta.
- **Postry vuelve a componer el mensaje:** conserva destinatarios, `Reply-To`, asunto, texto, HTML, adjuntos, `In-Reply-To` y `References`. Se pierden el nombre visible del remitente, otras cabeceras, las imágenes incrustadas por `cid` (llegan como adjuntos) y cualquier firma S/MIME o PGP.
- Límites: 15 MiB, 100 destinatarios, 10 conexiones por IP y 10 autenticaciones fallidas por IP y minuto. Un reintento con el mismo `Message-ID` y destinatarios no duplica el envío.
- **Configura el cliente con TLS obligatorio.** La librería anuncia `AUTH` antes de STARTTLS y lo rechaza (538), pero un cliente mal configurado habría enviado ya la contraseña en claro. En una red que no controles usa `implicitTls`.

## Reenvío automático

`createForwarding({ mailboxId, address })`, `confirmForwarding({ id, code })`, `listForwardings`, `deleteForwarding`, o `/api/v1/forwardings` y `/api/v1/forwardings/{id}/confirm`. Crear, confirmar y borrar exigen `manage`.

1. Al crearlo sale desde el buzón un correo con un código a la dirección de destino. No se reenvía nada hasta que ese código se entrega en `confirm`. Caduca en 24 horas y admite 5 intentos. El cuerpo de ese correo no se puede leer por la API.
2. Cada mensaje recibido en el buzón sale como **mensaje nuevo desde el buzón** (`Fwd: …`), con el original citado y sus adjuntos. Así pasa SPF, DKIM y DMARC como correo tuyo; el destinatario ve como remitente tu buzón, no el original.
3. No se reenvían rebotes, respuestas automáticas (`Auto-Submitted`), correo en cuarentena ni mensajes con `X-Loop`.

Lo envía el proceso de `startWorker` (o `forwardPending()` desde la librería), con 5 intentos; el fallo final emite `forwarding.failed`. Límites: 5 destinos por buzón, 100 por proyecto, 100 mensajes por destino y hora (el exceso no se reenvía), 3 confirmaciones por dirección y día. No se admiten destinos que reciba este mismo sistema.

Si el servidor de destino rechaza el correo de confirmación y lo devuelve entero, el código puede acabar en el rebote que recibe tu buzón.

## Auditoría

`listAuditEvents({ apiKey, limit, before, beforeId })` (permiso `manage`; `GET /api/v1/audit-events`) devuelve quién (`keyId`, `null` si lo hizo el operador desde la librería), qué (`action`, el nombre del método), sobre qué (`target`, un identificador o dirección) y el resultado: `ok`, `denied` (401 o 403) o `failed`. Se registran los envíos, los cambios de configuración y las lecturas de contenido (`getMessage`, `getAttachment`, `listMailboxMessages`, `getInboundMessage`); nunca cuerpos ni secretos.

No se registran los intentos con claves inválidas, `reencrypt`, `backup` ni el resto de lecturas. `purge` no borra la auditoría y no hay retención automática. Si la escritura del registro falla, la acción se mantiene y se emite el aviso de proceso `POSTRY_AUDIT_WRITE_FAILED`: no es un registro inmutable ni a prueba de manipulación.

## MTA-STS en la entrega directa

Con `smtpTransport.direct: true`, antes de entregar se consulta la política MTA-STS (RFC 8461) del dominio del destinatario: registro TXT `_mta-sts.<dominio>` y `https://mta-sts.<dominio>/.well-known/mta-sts.txt`, con certificado verificado, sin redirecciones, máximo 64 KiB y solo hacia direcciones públicas. Con `mode: enforce` se entrega únicamente a los MX que la política permite, con STARTTLS y certificado válido para el nombre del MX. Si no hay ninguno, el mensaje queda en cola con `SMTP_MTA_STS_MX_MISMATCH` (o el error de TLS) y solo rebota al agotar los reintentos. `testing` y `none` no cambian la entrega.

La política se guarda en la base de datos hasta `max_age`, se refresca a diario o cuando cambia su `id`, y un fallo al consultarla no borra la guardada. Se desactiva con `smtpTransport.mtaSts: false`. No se aplica a relés (`host`), a `mxHost` ni a conexiones SMTP propias. No hay DANE ni informes TLSRPT.

## Operación: mensajes, entregas, claves y métricas

- `GET /api/v1/messages/{id}` y `GET /api/v1/messages/{id}/events` (cliente: `getMessage`, `listMessageEvents`).
- `GET /api/v1/deliveries?status=`: estado por destinatario, paginado con `before` y `beforeId` (`updatedAt` e `id` de la última fila).
- `/api/v1/keys`: listar (`manage`), crear (`POST`), rotar (`POST /keys/{id}/rotate`) y revocar (`DELETE`). Crear, rotar y revocar exigen una clave con `read`, `send` y `manage`, sin restricciones ni caducidad, o el token de un administrador; así ninguna clave genera otra más amplia ni más duradera que ella. El secreto solo aparece en la respuesta de creación o rotación.
- `GET /api/v1/providers` es lo mismo que `GET /api/v1/connections`.
- `GET /api/v1/ready` responde 200 o 503 según conteste la base de datos; como `/health`, no pide clave.
- `GET /api/v1/metrics` (`read`): recuentos de cola, destinatarios y webhooks del proyecto en formato Prometheus.

## Estados de entrega

`delivery_uncertain` significa que la conexión se perdió después de `DATA`: el destinatario puede haber recibido el mensaje, así que Postry no lo reenvía solo. Decide con `resolveDelivery` / la ruta `resolve`.

## Cifrado de cuerpos en reposo (opcional)

`Postry.create({ encryption: { activeKey: 'k1', keys: { k1: clave32bytes } } })` (igual en `PostgresStore`) cifra con AES-256-GCM texto, HTML y MIME de drafts, plantillas, mensajes y entrantes. El formato `pe2` autentica tenant, proyecto, tabla, ID de fila y campo con AAD; mover ciphertext a otra fila, proyecto o campo hace que falle la autenticación. `pe1` sigue siendo legible para compatibilidad y `reencrypt()` lo migra a `pe2` antes de quitar claves antiguas. **No** cifra direcciones, asuntos, metadatos ni eventos. La clave la gestiona el integrador: sin ella los cuerpos no se recuperan. Para rotar, añade la clave nueva, márcala como activa, ejecuta `reencrypt()` y solo entonces retira la anterior. Lo escrito antes de activar el cifrado sigue en claro hasta `reencrypt()`.

## Propiedad de dominio

El worker revalida cada dominio una vez al día; tras 3 comprobaciones seguidas sin el TXT, deja de estar verificado. Un fallo de DNS no cuenta. Mantén publicado el registro. En modo captura (sin `smtpTransport`), el tenant `local` puede usar `.test` sin DNS.

## Webhooks

Cada petición lleva `x-postry-timestamp` (segundos Unix) y `x-postry-signature: sha256=HMAC(secreto, "<timestamp>.<cuerpo>")`. El receptor usa `verifyWebhookSignature({ secret, timestamp, body, signature })` de `postry/webhook` (rechaza firmas de más de 5 minutos) y deduplica por `x-postry-event-id`. Ambos backends aceptan la opción `webhook` (solo HTTP loopback, un destino).

Además, cada proyecto registra hasta 10 destinos HTTPS. `POST /api/v1/webhooks` con `{ "url" }` devuelve el secreto una sola vez; `GET /api/v1/webhooks` los lista sin secretos; `POST /webhooks/{id}/rotate` da un secreto nuevo (durante 24 h la cabecera lleva las firmas del nuevo y del anterior, separadas por comas); `DELETE /webhooks/{id}` elimina el destino y sus entregas pendientes. Añadir, rotar, borrar y reintentar exigen lo mismo que crear claves: una clave con `read`, `send` y `manage`, sin restricciones ni caducidad, o el token de un administrador.

Al añadir un destino se le envía un `POST` firmado `{ "id", "type": "webhook.verification", "challenge" }`. Solo se guarda si responde 2xx e incluye el valor de `challenge` en el cuerpo (se leen 1024 bytes). Así los eventos no pueden apuntarse a un tercero. Hay un máximo de 10 verificaciones por minuto y proyecto en cada proceso, y el error no revela qué contestó el otro extremo. El secreto aún no lo tiene el receptor en ese momento: debe contestar al reto sin comprobar la firma.

Cada evento creado después del alta genera una entrega por destino. Es correcta solo con respuesta 2xx en 5 s; no se siguen redirecciones ni se lee el cuerpo. No se conecta a direcciones privadas, loopback ni reservadas, y la conexión va a la dirección ya comprobada. Tras 8 intentos (30 s, 2 min, 8 min, 32 min, ~2 h y luego cada 6 h) queda en `failed`: se consulta con `GET /webhooks/{id}/deliveries?status=failed` y se reencola con `POST /webhooks/{id}/deliveries/{eventId}/retry`. Las entregas salen con el worker (o `dispatchEvents()`); un proceso que solo sirve la API no las envía. El worker no hace esperar al correo por ellas; cada destino tiene como mucho 5 en curso y las tandas alternan entre proyectos. La entrega es al menos una vez: deduplica por `x-postry-event-id`.

La opción `webhookDestinations: { allowPrivate, ca }` permite destinos internos o una CA propia; `allowPrivate: true` desactiva la protección SSRF para todos los proyectos.

Send acepta `from`, `to`, `subject`, `text` o `html`, y `idempotencyKey`. También acepta `Idempotency-Key`. Límite actual: 1 MiB por contenido, 100 destinatarios. Conflicto 409 si la misma clave idempotente se reutiliza con payload distinto. Los errores usan `{ error: { code, message }, requestId }`.

Antes de `createMailbox`, `createAlias` y `send`, el proyecto debe registrar su dominio y demostrar control de `_postry-verification.<dominio>` con el valor `postry-verification=<token>` devuelto al crearlo. Postry persiste solo SHA-256 del token y lo compara en tiempo constante. El dominio es globalmente único entre proyectos; los recursos y remitentes quedan limitados al proyecto autenticado. `PostryClient` expone `createDomain(domain)`, `verifyDomain(domain)` y `listDomains()`.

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

`PostgresStore.listenApi({ host, port })` (o `listen`) sirve el mismo router HTTP que SQLite, y `listenSmtp()` el mismo receptor, limitado a loopback en este backend. El CLI permite elegir PostgreSQL con `--backend postgres` y `POSTRY_DATABASE_URL`.

## Tipos

Cada subpath exportado incluye declaraciones (`types/`). `MailStore` es el contrato común: `Postry` responde de forma síncrona donde no hay E/S y `PostgresStore` siempre con promesas, así que usa `await` en código independiente del backend. Los consumidores TypeScript necesitan `@types/node`.

El contrato OpenAPI 3.1 está en [openapi.yaml](openapi.yaml). `PostryClient.listMailboxes({ limit })` y `listMailboxMessages(mailboxId, { limit })` son parte del SDK JavaScript. El dashboard optativo se sirve desde `/dashboard` por el listener local; su API key se conserva solo en memoria y el render usa `textContent` para el contenido de mensajes.

El receptor SMTP se inicia solo por llamada explícita a `listenSmtp()`. En la fachada SQLite puede anunciar STARTTLS si recibe `key` y `cert`; una instancia pública requiere `allowPublicSmtp: true`, TLS, validadores SPF/DMARC y RCPT limitado a mailboxes configurados. `250` se responde después del commit del MIME entrante. La fachada SQLite persiste cola y eventos en SQLite; `PostgresStore` conserva esos datos en PostgreSQL. `GET /api/v1/events` deriva tenant/proyecto de la API key. Los webhooks de la fachada SQLite son loopback, HMAC y scoped al proyecto.
