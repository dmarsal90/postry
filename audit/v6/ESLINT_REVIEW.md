# Avisos ESLint nuevos en V6

Base: los 96 clasificados en `audit/v5/ESLINT_SECURITY_REVIEW.md`. Salida completa: `evidence/eslint.json` (109 avisos, 0 errores).

| Ubicación | Avisos | Clasificación | Evidencia |
|---|---|---|---|
| `src/vault.js` `encrypt` (desde la migración a TypeScript) | 1 × object-injection | FALSE_POSITIVE_WITH_EVIDENCE | `activeKey` se valida con `Object.hasOwn(keys, activeKey)` al configurar el cifrado |
| `src/vault.js` `markLookalikes` | 6 × object-injection | FALSE_POSITIVE_WITH_EVIDENCE | `column` sale de la constante `SEALED_COLUMNS`; los valores de la fila solo se comparan, no se usan como clave |
| `audit/v6/tests/verification.audit.mjs` | 2 × non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Certificado y clave en un directorio temporal creado por la prueba |
| `audit/v6/tests/build.audit.mjs` | 3 × non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Nombres devueltos por `readdirSync` sobre `src/` y un directorio temporal propio |
| `audit/v6/evidence/mutate-generated.mjs` | 1 × non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Escribe en un directorio temporal recién creado por el propio script |

Tras separar las fachadas (ADR 0003), los avisos clasificados para `src/index.js` y `src/postgres-store.js` aparecen en `src/sqlite/` y `src/postgres/`: mismo código, mismo número por regla (109 en total, 0 errores).

Pruebas de paridad y arquitectura: 7 avisos más (116), todos sobre claves y rutas fijas de las propias pruebas; `src/` no cambia.

Fase C: los avisos nuevos en `src/` son 4 `detect-non-literal-fs-filename` en `attachments.js` (rutas con identificadores hasheados y clave validada); el resto, en pruebas.
