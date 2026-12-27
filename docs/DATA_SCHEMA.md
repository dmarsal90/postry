# Esquema de datos

SQLite es la base predeterminada. PostgreSQL tiene un esquema y adaptador separado; no se afirma paridad completa: sus contract tests existen parcialmente y las pruebas V4 quedaron omitidas sin `POSTRY_TEST_POSTGRES_URL`.

| Tabla SQLite | Datos | Aislamiento / reglas |
|---|---|---|
| tenants / projects | identidad y propiedad | proyecto pertenece a tenant |
| api_keys | digest, scopes, expiración y revocación | clave ligada a tenant/proyecto |
| verified_domains | desafío, verificación y revalidación | dominio verificado tiene propietario único |
| mailboxes / mailbox_aliases | direcciones y alias | dirección global única; alias se resuelve dentro del scope |
| messages / jobs | MIME lógico, estado e idempotencia; cola con leases | operaciones autenticadas por proyecto |
| inbound_messages | campos parseados, MIME y resultados de autenticación | mailbox y tenant/proyecto deben coincidir |
| delivery_recipients | estado SMTP por destinatario y respuesta | scope de mensaje |
| delivery_events / dsn_reports | outbox de eventos, intento webhook y dedupe DSN | tenant/proyecto y correlación firmada |
| drafts / draft_sends / templates | borradores, plantillas y envío idempotente | scope por proyecto |

Con cifrado opcional, cuerpos y MIME nuevos se guardan en formato `pe2`, AES-256-GCM con AAD derivado de tenant, proyecto, tabla, ID de fila y columna. Los valores `pe1` previos se leen con compatibilidad y `reencrypt()` los actualiza. Direcciones, asuntos y metadatos siguen sin cifrar.

El MIME entrante tiene límite configurable. Adjuntos no tienen una API propia de descarga. La recepción SMTP persiste el mensaje antes de responder `250`. Los detalles de estados, migraciones y límites se documentan en `docs/API.md` y `docs/OPERATIONS.md`.
