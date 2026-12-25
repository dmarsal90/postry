# TRD — diseño técnico

## Componentes

Paquete ESM: fachada `Postry`, persistencia SQLite `node:sqlite`, API HTTP con `node:http`, cliente fetch y CLI. `smtp-server` implementa el receptor SMTP propio; `smtp-transport.js` implementa el cliente SMTP directo con resolución MX y STARTTLS; `mailparser` parsea RFC 822. DKIM usa `node:crypto`; SPF/DMARC usan `node:dns`. No se usa un servicio relay externo. Versiones de dependencias directas fijadas en `package.json` y lockfile. La base usa migraciones versionadas y directorio local de datos.

## Límites

El primer runtime requiere Node >=22.13.0. HTTP solo inicia en loopback. SMTP también inicia en loopback por defecto; una instancia explícitamente autorizada puede enlazar SMTP público con TLS y validación SPF/DMARC. Las pruebas de interoperabilidad pública y entregabilidad real siguen pendientes. API key se guarda como SHA-256 de digest; el secreto solo se devuelve al crearla. Este hash no sustituye un gestor de secretos/cifrado de producción.

## Errores

La API devuelve JSON estructurado y status HTTP 4xx/5xx. No registrar cuerpos ni claves. Idempotencia compara payload canónico del mensaje por tenant/proyecto y clave. El job se reclama en transacción inmediata con lease y se recupera después de vencer. Backpressure limita jobs pendientes por proyecto. La captura local y el estado terminado se confirman juntos en SQLite.

## Persistencia

SQLite local, claves foráneas y transacciones. El archivo no debe compartirse entre hosts. El listener SMTP acepta solo mailbox addresses configuradas; el MIME se persiste en SQLite antes de responder 250. La cola de salida conserva estado por destinatario y recupera reintentos tras reinicio. El backup consistente, cifrado y restauración siguen pendientes.
