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
  UseCases --> Capture[Captura local]
```

No hay listener activo al importar el paquete. El API HTTP se inicia por llamada explícita y se liga a loopback.
