# Flujo de aplicación

```mermaid
flowchart LR
  App[Aplicación Node] --> Facade[Postry embebido]
  Facade --> Auth[Validación de API key y proyecto]
  Auth --> Tx[Transacción SQLite: mensaje + job]
  Tx --> Capture[Captura local durable]
  SDK[Cliente HTTP] --> API[API loopback /api/v1]
  API --> Auth
```

El flujo actual termina en captura local; no existe conexión SMTP saliente ni recepción SMTP.
