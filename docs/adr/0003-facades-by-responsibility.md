# ADR 0003 — Fachadas separadas por responsabilidad

2026-12-27. Aceptada. La decisión sobre una capa de aplicación común queda abierta.

## Contexto

`Postry` (SQLite) y `PostgresStore` reunían en una clase de más de mil líneas la autenticación, el SQL, la cola, la entrega y la recepción. El prompt maestro pide separar dominio, aplicación e infraestructura.

## Decisión

- Reglas puras compartidas en `src/*.ts` (`rules`, `access`, `delivery`, `domain-verification`, `dsn`, `vault`).
- Un módulo por responsabilidad y por almacenamiento en `src/sqlite/` y `src/postgres/`: `context`, `accounts`, `domains`, `mailboxes`, `content`, `messages`, `queue`, `delivery`, `events`, `inbound`, `maintenance`.
- Las clases conservan constructor, ciclo de vida, listeners y un método público por operación, que delega. El contrato de `types/` no cambia.

## Límite

No hay capa de aplicación común con puertos de repositorio: `Postry` es síncrona (`send`, `claimJob`, `listMessages`… devuelven valores) y `PostgresStore` asíncrona. Un caso de uso compartido exigiría que la API de SQLite pasara a devolver promesas, lo que rompe a quien la use hoy. Mientras no se decida, los casos de uso se escriben dos veces.

## Consecuencias

- Las operaciones nuevas se añaden en el módulo de su responsabilidad, en los dos almacenamientos.
- Las funciones de los módulos reciben la fachada entera; reducir esa dependencia a interfaces pequeñas es un paso posterior.

La fase C añadió `templates`, `suppressions` y `attachments` en cada backend.
