# ADR 0001: runtime y SQLite inicial

- Estado: aceptada provisionalmente para el primer incremento local.
- Fecha: 2026-12-25.

## Contexto

El entorno disponible tiene Node.js 22.22.2 y no puede resolver `registry.npmjs.org`. Node documenta `node:sqlite`, pero en Node 22 su disponibilidad es experimental. La línea 22 es Maintenance LTS según el calendario oficial consultado; hay líneas LTS más nuevas a la fecha del prompt, pero no están instaladas en este entorno. Elegir un addon nativo externo hoy impediría instalación/revisión offline.

## Decisión

El incremento local usa ESM JavaScript y `node:sqlite`, sin dependencias npm de runtime. El paquete exige Node >=22.13.0. La advertencia experimental es una limitación explícita y esta decisión debe revisarse antes de release, idealmente al probar el runtime LTS vigente y alternativas mantenidas. La API de persistencia queda detrás de una clase interna para permitir migración posterior.

## Consecuencias

- Instalación de desarrollo y ejecución no necesitan servicios externos ni instalación de módulos.
- Node 22 puede imprimir una advertencia experimental.
- No se declara soporte de producción ni compatibilidad CJS.
- No se introducen Drizzle ni adaptadores PostgreSQL hasta existir necesidades y pruebas.

## Fuentes

- Calendario Node.js: https://github.com/nodejs/Release
- Documentación `node:sqlite`: https://nodejs.org/api/sqlite.html
