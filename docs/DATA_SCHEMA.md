# Esquema de datos

SQLite es la base predeterminada; `PostgresStore` usa tablas equivalentes con prefijo `postry_`. El comportamiento observable se prueba igual en ambos (`audit/v5/tests/contract.audit.mjs`).

| Tabla SQLite | Datos | Aislamiento / reglas |
|---|---|---|
| tenants / projects | identidad y propiedad | proyecto pertenece a tenant |
| api_keys | digest, scopes, expiración y revocación | clave ligada a tenant/proyecto |
| verified_domains | desafío, verificación y revalidación | dominio verificado tiene propietario único |
| mailboxes / mailbox_aliases | direcciones y alias | dirección global única |
| messages / jobs | contenido, estado e idempotencia; cola con leases | filtrado por proyecto |
| inbound_messages | campos parseados, MIME y resultados de autenticación | mailbox y tenant/proyecto deben coincidir |
| delivery_recipients | estado SMTP por destinatario | scope de mensaje |
| delivery_events / dsn_reports | outbox, intentos de webhook y dedupe de DSN | tenant/proyecto y correlación firmada |
| drafts / draft_sends / templates | borradores, plantillas y envío idempotente | scope por proyecto |

PostgreSQL añade `postry_smtp_rate_limits` (contador por IP de origen) y `postry_schema_migrations`.

## Migraciones

- Se aplican al abrir (`Postry.create`, `PostgresStore.migrate()`). PostgreSQL usa bloqueo consultivo, registra la versión (actual: 8) y rechaza un esquema más nuevo.
- Versión 7: fechas de listados a `timestamptz(3)`, la precisión que un cursor `Date` puede representar, y tabla de límites SMTP.
- SQLite 12 y PostgreSQL 8: marcan los cuerpos antiguos que imitan un valor cifrado. Una fila solo se considera cifrada si todas sus columnas tienen la forma exacta.
- SQLite: índices de borradores y de almacenamiento entrante por proyecto, creados de forma idempotente.
- `audit/v5/evidence/upgrade-history.mjs` actualiza bases escritas por cada versión anterior del almacenamiento.

## Cifrado

Con `encryption`, cuerpos y MIME se guardan como `pe2` (AES-256-GCM con AAD de tenant, proyecto, tabla, fila y columna). `pe1` se sigue leyendo y `reencrypt()` lo actualiza. Sin `encryption`, un contenido de usuario que empiece como un valor sellado se guarda con el prefijo literal `p00:` para no confundirlo al leer. Direcciones, asuntos, metadatos y eventos no se cifran.

La recepción SMTP persiste el mensaje antes de responder `250`. No hay API de adjuntos.
