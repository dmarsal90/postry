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
| Reglas | `rules.js`, `access.js`, `delivery.js`, `domain-verification.js` | Sin almacenamiento, red ni protocolo |
| Protocolos | `domain-auth.js`, `dkim.js`, `dsn.js`, `mime.js`, `smtp-transport.js`, `webhook.js` | Sin acceso a base de datos |
| Adaptadores de entrada | `http-api.js`, `inbound-smtp.js` | Uno de cada, compartidos por ambos backends |
| Almacenamiento | `index.js` + `sqlite-schema.js`; `postgres-store.js` + `postgres-schema.js` + `postgres-queue.js` | SQL propio de cada motor |

`audit/v5/tests/architecture.audit.mjs` comprueba estas reglas y que las declaraciones de `types/` coincidan con los métodos reales. `npm run check` exige sintaxis, `typecheck` (con consumidor TypeScript estricto en `test/types/`), ESLint Security con complejidad ciclomática máxima 20 y el inventario de licencias. El código es JavaScript con JSDoc: no hay migración a TypeScript ni `strict` sobre `src/`.

La paridad se prueba ejecutando los mismos escenarios en los dos backends (`audit/v5/tests/`). Las fachadas siguen siendo dos archivos grandes porque su SQL y sus transacciones difieren; la duplicación medida y sus clones están en `audit/v5/ARCHITECTURE_REPORT.md`.

No se enlazan listeners al importar el paquete. No se afirma interoperabilidad ni entregabilidad pública.
