# ADR 0004: `node:http`, validación propia, SQL directo y un solo paquete

## Contexto

El prompt maestro sugiere Hono, Zod, Drizzle y un monorepo, y admite alternativas justificadas.

## Decisión

- HTTP con `node:http`: una tabla de rutas en `http-api.ts`, sin middleware de terceros.
- Validación en `rules.ts`, `attachment-rules.ts` y `config.ts`, comunes a SQLite y PostgreSQL.
- SQL directo (`node:sqlite` y `pg`) detrás de un módulo por responsabilidad y backend.
- Un paquete con subpaths; no se crean workspaces vacíos.
- Contratos: se declaran cuando existe una implementación (puertos de `MailStore`, `BlobStore`). Los de proveedores, secretos, sincronización y auditoría llegarán con sus adaptadores.

## Consecuencias

Menos dependencias y cadena de suministro. A cambio: la validación y el enrutado se mantienen a mano, el SQL se escribe dos veces (lo vigilan las pruebas de paridad) y las filas de base de datos no están tipadas. Revisar si aparece un tercer backend o si la API necesita negociación de contenido, streaming o middleware.
