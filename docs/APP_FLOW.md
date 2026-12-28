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
  Worker --> Direct[Transporte SMTP propio: MX + STARTTLS]
  Direct --> MX[MX destino]
  Direct --> DKIM[Firma DKIM RSA-SHA256]
  SMTP[Instancia independiente de Postry] --> Listener[Receptor SMTP]
  Listener --> Allow[RCPT allowlist de mailboxes]
  Allow --> Auth[SPF / DKIM / DMARC]
  Allow --> Parser[MailParser con límite]
  Parser --> Inbound[(MIME durable en SQLite)]
  Inbound --> Events[Outbox de eventos y webhooks HMAC]
```

El diagrama nombra SQLite; con `PostgresStore` el flujo es el mismo sobre PostgreSQL.

El worker conserva estado por destinatario, reintenta 4xx y registra 5xx como rebotes. El receptor responde 250 después de persistir el MIME. La validación funcional usa dos instancias locales; interoperabilidad pública y entregabilidad real se validan por separado en staging.
