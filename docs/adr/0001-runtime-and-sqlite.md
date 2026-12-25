# ADR 0001: runtime y SQLite inicial

- Estado: aceptada provisionalmente para el primer incremento local.
- Fecha: 2026-12-25.

## Contexto

El entorno disponible tiene Node.js 22.22.2. Node documenta `node:sqlite`, pero en Node 22 su disponibilidad es experimental. La línea 22 es Maintenance LTS; Node 24 y 26 se añaden al CI. Elegir un addon nativo SQLite supondría dependencias nativas multiplataforma.

## Decisión

El core local usa ESM JavaScript y `node:sqlite`. El paquete exige Node >=22.13.0. Para protocolos de correo se fijan `smtp-server` y `mailparser`; `nodemailer` queda como dependencia de desarrollo para cliente de prueba. La advertencia experimental en Node 22 es una limitación explícita y la decisión debe revisarse antes de release. La persistencia queda detrás de la fachada `Postry` para permitir migración posterior.

## Consecuencias

- Instalación no necesita servicios externos; npm instala dependencias de protocolo mantenidas.
- Node 22 puede imprimir una advertencia experimental.
- No se declara soporte de producción ni compatibilidad CJS.
- No se introducen Drizzle ni adaptadores PostgreSQL hasta existir necesidades y pruebas.

## Fuentes

- Calendario Node.js: https://github.com/nodejs/Release
- Documentación `node:sqlite`: https://nodejs.org/api/sqlite.html
