# Arquitectura

Postry es un paquete ESM para Node con dos backends intercambiables: `Postry` (SQLite, predeterminado) y `PostgresStore` (optativo). Ambos implementan el puerto `MailStore` descrito en `types/common.d.ts`. La API HTTP y SMTP se inician de forma explícita y quedan en loopback; el modo local solo captura mensajes.

```mermaid
flowchart TB
  App[Aplicación Node] --> Store
  CLI[bin/postry.js] --> Store
  SDK[PostryClient] --> HTTP[http-api.js: único router]
  HTTP --> Store[MailStore: Postry / PostgresStore]
  SMTPIn[inbound-smtp.js: único receptor] --> Store
  Store --> Rules[rules.js, access.js, delivery.js: reglas puras]
  Store --> Vault[vault.js]
  Store --> SQLite[(SQLite)]
  Store --> PG[(PostgreSQL)]
  Store --> Out[smtp-transport.js]
  SMTPIn --> Auth[domain-auth.js, dkim.js, dsn.js]
  Store --> Hook[webhook.js]
```

| Capa | Módulos | Regla |
|---|---|---|
| Reglas | `rules.js`, `access.js`, `delivery.js`, `domain-verification.js`, `attachment-rules.js`, `config.js`, `audit.js`, `mailbox-rules.js` (incluye reglas de recepción y escáner), `user-rules.js`, `submission.js`, `forwarding-rules.js`, `connections.js`, `oauth.js`, `provider-send.js`, `smtp-connection.js` | Sin almacenamiento, red ni protocolo |
| Protocolos | `domain-auth.js`, `dkim.js`, `dsn.js`, `mime.js`, `smtp-transport.js`, `mta-sts.js`, `imap.js`, `webhook.js` | Sin acceso a base de datos |
| Adaptadores de entrada | `http-api.js`, `inbound-smtp.js` | Uno de cada, compartidos por ambos backends |
| Ficheros | `attachments.js` (almacén local y lectura MIME), `s3-object-store.js` | Cumplen el puerto `BlobStore` |
| Almacenamiento | `index.js` + `sqlite/` (incluye `operations.js`: claves, entregas, métricas) + `sqlite-schema.js`; `postgres-store.js` + `postgres/` + `postgres-schema.js` + `postgres-queue.js` | SQL propio de cada motor; sin ciclos ni cruces entre backends |

`audit/v5/tests/architecture.audit.mjs` y `audit/v6/tests/architecture.audit.mjs` comprueban estas reglas y que las declaraciones de `types/` coincidan con los métodos reales. `npm run check` exige sintaxis, `typecheck` (con consumidor TypeScript estricto en `test/types/`), ESLint Security con complejidad ciclomática máxima 20 y el inventario de licencias. El código es TypeScript estricto con el `.js` generado junto a cada `.ts` (ADR 0002).

La paridad se prueba ejecutando los mismos escenarios en los dos backends (`audit/v5/tests/` y `audit/v6/tests/parity.audit.mjs`). Cada fachada delega en módulos por responsabilidad (ADR 0003). La evaluación SOLID y las diferencias conocidas entre backends están en `audit/v6/ARCHITECTURE_REPORT.md`.

`MailStore` es la unión de un puerto por responsabilidad (cuentas, dominios, buzones, contenido, mensajes, eventos, mantenimiento, ejecución, supresiones y adjuntos).

Para añadir una operación: declararla en `types/` (en su puerto), implementarla en el módulo de la misma responsabilidad de `sqlite/` y de `postgres/`, delegar desde las dos fachadas y añadirla a la prueba de paridad.

No se enlazan listeners al importar el paquete. No se afirma interoperabilidad ni entregabilidad pública.
