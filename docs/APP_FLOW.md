# Flujo de aplicación

```mermaid
flowchart LR
  App[Aplicación Node] --> Facade[Postry embebido]
  SDK[Cliente HTTP] --> API[API loopback /api/v1]
  API --> Auth[API key y scope de proyecto]
  Facade --> Auth
  Auth --> Tx[Transacción SQLite: mensaje + job]
  Tx --> Queue[Cola durable con lease]
  Queue --> Worker[Worker local]
  Worker --> Capture[Captura local idempotente]
  SMTP[Cliente SMTP de prueba] --> Listener[SMTP solo loopback]
  Listener --> Allow[RCPT allowlist de mailboxes]
  Allow --> Parser[MailParser con límite]
  Parser --> Inbound[(MIME durable en SQLite)]
```

El envío queda en cola hasta que corre el worker. El receptor SMTP de prueba responde 250 después de persistir el MIME. No existe conexión SMTP saliente.
