# Arquitectura actual y deuda V4

Postry es un paquete ESM para Node. `Postry` es la fachada principal y usa SQLite como almacenamiento predeterminado; `PostgresStore` es un adaptador optativo separado. La API HTTP se inicia explícitamente y queda en loopback. El receptor SMTP y el transporte saliente también se inician/ejecutan de forma explícita; el modo local solo captura mensajes.

```mermaid
flowchart TB
  App[Aplicación Node] --> Facade[Postry / fachada pública]
  CLI[CLI] --> Facade
  SDK[PostryClient] --> HTTP[API HTTP loopback]
  Facade --> UseCases[Reglas y operaciones]
  UseCases --> SQLite[(SQLite predeterminado)]
  PG[PostgresStore optativo] --> PGDB[(PostgreSQL)]
  UseCases --> Queue[Cola persistente y leases]
  Queue --> Worker[Worker]
  Worker --> Local[Captura local]
  Worker --> SMTPOut[Transporte SMTP de Postry]
  SMTPOut --> MX[MX remoto, solo modo de entrega habilitado]
  SMTPIn[Receptor SMTP de Postry] --> MIME[mailparser]
  MIME --> Auth[SPF / DKIM / DMARC]
  Auth --> Store[SQLite o PostgresStore]
  Store --> Outbox[Eventos persistidos]
  Outbox --> Webhook[Webhook loopback firmado]
```

Los módulos `access.js`, `delivery.js`, `domain-verification.js`, `domain-auth.js`, `dkim.js`, `dsn.js`, `vault.js`, `webhook.js` y `smtp-transport.js` contienen reglas o servicios compartidos. No hay todavía una arquitectura hexagonal completa: `src/index.js` concentra fachada, SQLite, API y SMTP; `src/postgres-store.js` conserva SQL y flujos duplicados. No hay TypeScript estricto ni `checkJs` completo. POSTRY-042 sigue abierto; ver `audit/v4/ARCHITECTURE_REPORT.md`.

No se enlazan listeners públicos al importar el paquete. API solo loopback. El listener SMTP público requiere opt-in, TLS y autenticación de dominio, y permanece pendiente de staging. No se afirma interoperabilidad ni entregabilidad pública.
