# TRD — diseño técnico

## Componentes

Paquete ESM: fachada `Postry`, persistencia SQLite `node:sqlite`, API HTTP con `node:http`, cliente fetch y CLI. `smtp-server` implementa el listener SMTP local; `mailparser` parsea RFC 822; `nodemailer` es dependencia de desarrollo para pruebas SMTP loopback. Versiones fijadas en `package.json` y lockfile. La base usa migración versionada y directorio local de datos.

## Límites

El primer runtime requiere Node >=22.13.0. La API de red solo puede iniciar en loopback. Mensajes locales no se entregan. API key se guarda como SHA-256 de digest; el secreto solo se devuelve al crearla. Este hash no sustituye un gestor de secretos/cifrado de producción.

## Errores

La API devuelve JSON estructurado y status HTTP 4xx/5xx. No registrar cuerpos ni claves. Idempotencia compara payload canónico del mensaje por tenant/proyecto y clave. El job se reclama en transacción inmediata con lease y se recupera después de vencer. Backpressure limita jobs pendientes por proyecto. La captura local y el estado terminado se confirman juntos en SQLite.

## Persistencia

SQLite local, claves foráneas y transacciones. El archivo no debe compartirse entre hosts. El listener SMTP acepta solo loopback y mailbox addresses configuradas; el MIME se persiste en SQLite antes de responder 250. El backup consistente, cifrado y restauración siguen pendientes.
