# Informe de arquitectura (V5)

| Métrica | Antes (auditoría inicial / V4) | V5 | Evidencia |
|---|---|---|---|
| Complejidad ciclomática máxima | 94 | 20 (gate en ESLint) | `evidence/complexity.json` |
| Duplicación en `src/` y `bin/` | 6,21 % | 1,69 % (12 clones) | `evidence/jscpd.json` |
| Errores de `checkJs` | 97 | 0 (175 con los tipos de dependencias instalados, antes de corregir) | `evidence/typecheck.log` |
| Declaraciones `.d.ts` | ninguna | todos los subpaths exportados | `types/`, `test/types/consumer.ts` |
| Routers HTTP / receptores SMTP | 2 / 2 | 1 / 1 | `tests/architecture.audit.mjs` |
| Paridad entre backends | parcial | mismos escenarios en ambos | `tests/contract.audit.mjs`, `resilience.audit.mjs` |

Capas y diagrama: [`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md).

## Duplicación que queda

Los 12 clones son preámbulos de validación y autorización que repiten las dos fachadas, listas de columnas y la cláusula de cursor. Las fachadas no se fusionan: SQLite es síncrono y PostgreSQL usa transacciones asíncronas con bloqueos de fila, así que unificarlas obligaría a introducir una abstracción de SQL o a volver asíncrona la API pública de SQLite (cambio incompatible). Es una decisión de diseño, no un defecto oculto; el contrato compartido es el control de que no diverjan.

## Límites

- JavaScript con JSDoc; no se ha migrado a TypeScript ni activado `strict` sobre `src/`. Las declaraciones públicas se escriben a mano: un test compara sus métodos con los reales, pero no sus firmas completas.
- `src/index.js` (~1160 líneas) y `src/postgres-store.js` (~1090) siguen siendo grandes.
