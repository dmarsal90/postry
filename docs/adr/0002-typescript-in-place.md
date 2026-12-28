# ADR 0002 — Migración a TypeScript sin cambiar rutas

2026-12-27. Aceptada.

## Contexto

El prompt maestro pide TypeScript estricto. Las auditorías V1–V6 importan `src/*.js` y no se modifican, y Node 22.13 no ejecuta TypeScript.

## Decisión

Cada módulo se migra a `src/nombre.ts`; `tsc -p tsconfig.build.json` (`strict`) genera `src/nombre.js` al lado. El JavaScript generado se versiona: con `ignore-scripts=true` npm no ejecuta `prepare` ni `pretest`, y un clon quedaría sin compilar. CI y una prueba fallan si ambos se desajustan. El paquete publica el JavaScript generado, así que rutas y exports no cambian. ESLint Security y la complejidad se aplican sobre el JavaScript generado, sin dependencias nuevas.

## Consecuencias

- Cada cambio en un `.ts` se confirma junto con su `.js`.
- La migración es por módulos; los pendientes siguen en JavaScript con `checkJs` no estricto.
- `types/` sigue escrito a mano hasta migrar las fachadas.

Desde la fase B todos los módulos de `src/` tienen fuente `.ts`.
