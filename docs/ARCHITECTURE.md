# Arquitectura inicial

El dominio se mantiene detrás de una fachada pequeña. SQLite y HTTP son adaptadores del paquete inicial; no se crean paquetes vacíos. Este diseño permite extraer puertos/adaptadores cuando existan más implementaciones.

```mermaid
flowchart TB
  UserCode[Aplicación embebida] --> PublicAPI[Postry API]
  CLI[CLI] --> PublicAPI
  SDK[HTTP SDK] --> HTTP[HTTP loopback]
  HTTP --> UseCases[Casos de uso]
  PublicAPI --> UseCases
  UseCases --> SQLite[(SQLite local)]
  SQLite --> Queue[Jobs con leases]
  Queue --> Worker[Worker local]
  Worker --> Capture[Captura local]
  SMTPClient[Cliente SMTP de prueba] --> SMTP[Listener SMTP loopback]
  SMTP --> MimeParser[MailParser]
  MimeParser --> SQLite
```

No hay listener activo al importar el paquete. REST y SMTP se inician por llamada explícita y se ligan a loopback.
