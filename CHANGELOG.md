# Changelog

## Sin publicar (V6)

- API HTTP: mensaje y sus eventos, entregas por destinatario, gestión de claves, `/ready` y `/metrics`.
- MTA-STS en la entrega directa, activado por defecto (`smtpTransport.mtaSts: false` lo apaga). **Cambio de comportamiento:** ante un dominio con `mode: enforce`, el correo queda en cola si ningún MX permitido ofrece TLS válido. SQLite pasa al esquema 19 y PostgreSQL al 17.
- Autorización de cuentas Google y Microsoft con OAuth2 y PKCE: tokens cifrados, renovación y revocación, por proyecto. Todavía sin sincronización.
- Envío opcional (`providerSending`) por Gmail API o Microsoft Graph para mensajes cuyo remitente es una cuenta conectada.
- Reenvío automático de un buzón a una dirección confirmada, como mensaje nuevo desde el buzón. Corregido: los asuntos con dos puntos (`Re:`, `Fwd:`) salían con un espacio de más.
- Envío autenticado desde clientes de correo (`listenSubmission`, STARTTLS o TLS implícito). Corregido: un cambio de contraseña durante un inicio de sesión dejaba una sesión abierta con la contraseña anterior.
- Usuarios con rol `admin` o `member` por proyecto, tokens limitados a sus buzones e inicio de sesión opcional con contraseña. SQLite pasa al esquema 17 y PostgreSQL al 15.
- Recepción: reglas, catch-all opcional, liberación de cuarentena e interfaz `scanner`. **Cambio de comportamiento:** `postmaster@` y `abuse@` de un dominio verificado con buzón se aceptan aunque no exista esa dirección. SQLite pasa al esquema 16 y PostgreSQL al 14.
- Buzones: leído, carpetas, etiquetas, búsqueda por remitente, asunto y fecha, responder y reenviar. **Cambio de comportamiento:** cada mensaje recibido trae `mailboxId`, `headerFrom`, `read`, `folder` y `labels`. SQLite pasa al esquema 15 y PostgreSQL al 13.
- Auditoría por proyecto (`listAuditEvents`), claves restringidas por remitente o IP y límite de fallos de autenticación en la API (429). **Cambio de comportamiento:** una clave con `allowedIps` fuera de rango recibe 401. PostgreSQL pasa al esquema 12; SQLite al 14.
- Recepción por IMAP (dependencia opcional `imapflow`): conexión de solo lectura, sincronización incremental manual y deduplicación; PostgreSQL pasa al esquema 11.
- Conexiones SMTP propias con contraseña de aplicación u OAuth2 (XOAUTH2), TLS verificado y bloqueo de destinos privados.
- Configuración `mode`/`database`/`queue`/`storage` validada antes de crear nada; `restore` valida antes de copiar. `dataDir` o `databaseFile` vacíos ahora son un error.
- Todo `src/` en TypeScript estricto.
- Adjuntos en el envío y lectura de adjuntos enviados y recibidos, fuera de la base de datos. `backup` copia además `<destino>.attachments`.
- Historial de versiones de plantillas y previsualización de una versión concreta.
- Lista de supresión por proyecto y `replay` de mensajes fallidos. **Cambio de comportamiento:** tras un rechazo del destinatario, los siguientes envíos a esa dirección devuelven 422 hasta quitarla de la lista.
- Envío programado (`sendAt`), `cancel`, `tags` y `metadata`; estados `scheduled` y `cancelled`.
- `cc`, `bcc`, `replyTo` y cabeceras permitidas al enviar y en drafts (esquema SQLite 13, PostgreSQL 9). DKIM firma también `Cc`, `Reply-To` y `List-Unsubscribe`.
- **Cambio de comportamiento:** `Postry.create` y `PostgresStore` rechazan opciones desconocidas en lugar de ignorarlas.
- **Cambio de comportamiento:** PostgreSQL responde como SQLite: 404 al crear un proyecto o una clave sobre un tenant o proyecto inexistente, 401 si `createMailbox` recibe un `tenantId`/`projectId` ajeno, y crea el tenant `local` cuando hace falta. SQLite responde 404 en `createApiKey` en vez del error de la base de datos.
- `listEvents` de PostgreSQL devuelve `data`, `status` y `attempts`.
- SQLite valida la clave de idempotencia antes que el dominio remitente, como PostgreSQL.
- Al actualizar (esquema SQLite 12, PostgreSQL 8) se marcan como texto literal los cuerpos guardados antes que imitaban un valor cifrado, que dejaban ilegible el buzón e impedían activar el cifrado.

## Sin publicar (remediación V4 y V5)

- **Cambio de comportamiento:** PostgreSQL conserva las mayúsculas de los destinatarios, como SQLite. Una clave de idempotencia usada antes con mayúsculas devolvería conflicto una vez.
- **Cambio de comportamiento:** guardar un borrador con un id inexistente devuelve 404 en ambos backends.
- Declaraciones TypeScript publicadas; `beforeId` en los listados; `getMessage` y `getDraft` en ambos backends.
- PostgreSQL: mismo router HTTP y receptor SMTP que SQLite (SPF, DKIM, DMARC, límites), cuota sin carrera, webhooks fuera de la transacción, esquema 7.
- Cifrado `pe2` ligado a tenant, proyecto, fila y campo; corregido un cuerpo entrante que podía romper el listado del buzón sin cifrado.
- SPF: prefijos `ip6`, sintaxis `//` de `a`/`mx` y `permerror` al superar el límite de consultas.
- Entregas: un lease agotado emite evento; los destinatarios ya confirmados cuentan en `partial_bounce`.
- Índices SQLite para borradores y almacenamiento entrante.

## Remediación V3

- **Cambio incompatible:** la firma de webhook cubre `timestamp.cuerpo` y añade `x-postry-timestamp`.
- **Cambio incompatible:** crear un mailbox o alias en un dominio ajeno responde 403 exista o no la dirección.
- **Cambio incompatible:** la entrega directa a redes privadas requiere `allowPrivateMx`.
- DKIM interoperable y con límites; SPF/DMARC/DSN y transporte SMTP endurecidos; SMTPUTF8.
- Estado `delivery_uncertain` resoluble; permisos y rotación de claves; límites por proyecto; borrado, retención y paginación; cifrado opcional en reposo; revalidación de dominios.

## 0.1.0 — 2026-12-25

- Primer incremento local con almacenamiento SQLite nativo, proyectos y claves acotadas, captura idempotente, API loopback, cliente y CLI.
- Cola SQLite con leases vencibles, backpressure y retry limitado; receptor SMTP de pruebas solo en loopback y API básica de buzones.
- No incluye entrega SMTP pública ni buzones completos.
