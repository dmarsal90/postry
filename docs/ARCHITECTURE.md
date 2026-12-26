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
  Worker --> DirectSMTP[Transporte SMTP Postry: MX + STARTTLS]
  DirectSMTP --> RemoteSMTP[MX remoto]
  DKIM[DKIM signer] --> DirectSMTP
  SMTPClient[Instancia Postry independiente] --> SMTP[Listener SMTP entrante]
  SMTP --> MimeParser[MailParser]
  SMTP --> DomainAuth[SPF / DKIM / DMARC]
  MimeParser --> SQLite
  SQLite --> Events[Outbox de eventos y webhooks]
```

No hay listener activo al importar el paquete. REST siempre queda en loopback. SMTP se inicia por llamada explícita y queda en loopback por defecto; un listener público requiere habilitación expresa, certificado TLS y validación SPF/DMARC. La categoría pública sigue pendiente de staging.

`PostgresQueue` y `S3ObjectStore` existen como adaptadores optativos separados y no sustituyen todavía el store SQLite de la fachada `Postry`. Su avance y límites están en [SCALE_PROFILE.md](SCALE_PROFILE.md).
