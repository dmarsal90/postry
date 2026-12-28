# Arquitectura V6: evaluación SOLID y mantenibilidad

Revisión propia del 27-12-2026, no independiente. Las reglas de dependencia y la paridad se comprueban con pruebas; el resto es juicio de revisión.

## Estructura

Reglas puras → protocolos → adaptadores de entrada (HTTP y SMTP) → dos almacenamientos (`Postry`/SQLite y `PostgresStore`), cada uno con una fachada y módulos por responsabilidad. Diagrama y tabla de capas en `docs/ARCHITECTURE.md`.

Comprobado (`audit/v6/tests/architecture.audit.mjs` y `audit/v5/tests/architecture.audit.mjs`): sin ciclos de importación, sin cruces entre backends, los módulos de almacenamiento no importan las fachadas y `types/` coincide con los métodos reales.

## SOLID

| Principio | Estado | Detalle |
|---|---|---|
| Responsabilidad única | Cumple en lo principal | Fachadas de 137 y 165 líneas que delegan. Funciones de más de 55 líneas: las dos migraciones de esquema (138 y 120), `createVault` (70), `startInboundSmtp` (61) y `sendDraft` (menos de 60). `context` reúne las utilidades comunes de cada backend. |
| Abierto/cerrado | Parcial | Transporte, resolutor DNS, webhook y cifrado se inyectan. Añadir una operación obliga a tocar `types/`, dos módulos y dos fachadas. |
| Sustitución de Liskov | Parcial | La prueba de paridad compara campos y errores de ambos backends. Quedan las diferencias de abajo. |
| Segregación de interfaces | No cumple | `MailStore` es una sola interfaz con todas las operaciones; HTTP la recibe entera. Dividirla por responsabilidad es compatible si `MailStore` pasa a extender las partes. |
| Inversión de dependencias | Parcial | Las reglas no dependen de infraestructura y los adaptadores de entrada dependen de `MailStore`. No hay puertos de repositorio: cada módulo de almacenamiento ejecuta su SQL. |

No es una arquitectura hexagonal estricta: no hay capa de aplicación común porque `Postry` es síncrona y `PostgresStore` asíncrona. Se mantienen las dos implementaciones por decisión del propietario (ADR 0003).

## Corregido en esta revisión

- PostgreSQL aceptaba en `createMailbox` un `tenantId` ajeno que SQLite rechazaba (el buzón se creaba en el tenant de la clave, sin cruce de datos).
- Tenant o proyecto inexistente: error crudo de la base de datos en vez de 404.
- `listEvents` de PostgreSQL no devolvía `data`, `status` ni `attempts`, declarados o presentes en SQLite.
- Orden de validación distinto en `send`.
- `send` y `sendDraft` duplicaban cuota, inserción y encolado: ahora comparten `queueMessage` en cada backend.
- Ciclo `postgres/context` ↔ `postgres/maintenance`.
- Importaciones sin usar; `noUnusedLocals` activado.
- Opciones mal escritas ignoradas en silencio (por ejemplo, un `encryption` mal escrito guardaba en claro).

## Diferencias conocidas entre backends

| Diferencia | Por qué sigue |
|---|---|
| `queueStats` llama al trabajo terminado `completed` en PostgreSQL y `completed_local_capture`/`completed_remote_delivery` en SQLite | Unificarlo cambia datos guardados y lo que leen los consumidores |
| `listEvents` de PostgreSQL no devuelve `deliveredAt` | Requiere columna y migración |
| Fechas `Date` en PostgreSQL y texto en SQLite, en uso como librería (por HTTP son iguales) | El contrato declara `string \| Date` |
| `Postry` síncrona y `PostgresStore` asíncrona | Decisión del propietario |

## Deuda pendiente

Lógica de negocio escrita dos veces (una por backend), filas de base de datos como `any`, `MailStore` sin segregar, migraciones de esquema monolíticas y cuatro módulos en JavaScript.
