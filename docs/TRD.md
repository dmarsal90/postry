# TRD — diseño técnico

## Componentes

Paquete ESM sin dependencias externas: fachada `Postry`, persistencia SQLite `node:sqlite`, API HTTP con `node:http`, cliente fetch, CLI. La base usa migración versionada y directorio local de datos.

## Límites

El primer runtime requiere Node >=22.13.0. La API de red solo puede iniciar en loopback. Mensajes locales no se entregan. API key se guarda como SHA-256 de digest; el secreto solo se devuelve al crearla. Este hash no sustituye un gestor de secretos/cifrado de producción.

## Errores

La API devuelve JSON estructurado y status HTTP 4xx/5xx. No registrar cuerpos ni claves. Idempotencia compara payload canónico del mensaje por tenant/proyecto y clave.

## Persistencia

SQLite local, claves foráneas y transacciones. El archivo no debe compartirse entre hosts. WAL/backup consistente, cifrado y restauración se documentan como trabajo posterior hasta disponer de implementación y pruebas.
