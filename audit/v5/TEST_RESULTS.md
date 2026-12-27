# Resultados de pruebas (V5)

2026-12-27. Loopback, PostgreSQL 17.12 en contenedor desechable, base nueva por ejecución. No se envió correo real. Salidas originales en `evidence/`.

## Matriz (PASS / FAIL, 0 omitidas en todas)

| Suite | Node 22.13.0 | Node 22.24 | Node 24 | Node 26 |
|---|---|---|---|---|
| Producto (`test/`) | 43 / 0 | 43 / 0 | 43 / 0 | 43 / 0 |
| Auditoría V1 | 34 / 3 | 34 / 3 | 34 / 3 | 34 / 3 |
| Auditoría V2 | 49 / 2 | 49 / 2 | 49 / 2 | 49 / 2 |
| Auditoría V3 | 163 / 0 | 163 / 0 | 163 / 0 | 163 / 0 |
| V5 (nuevas) | 49 / 0 | 49 / 0 | 49 / 0 | 49 / 0 |

La auditoría V4 no aportó pruebas propias ejecutables: sus regresiones están en `test/`. Los 5 fallos son históricos; ver [REGRESSION_REPORT.md](REGRESSION_REPORT.md).

En el host sin PostgreSQL (Node 22.22.2) `npm test` da 34 superadas y 9 omitidas: 8 requieren `POSTRY_TEST_POSTGRES_URL` y 1 solo corre en CI. Las 9 se ejecutaron y pasaron en los contenedores (`CI=true`).

## Otras comprobaciones

| Comprobación | Resultado | Evidencia |
|---|---|---|
| `npm run check` (sintaxis, typecheck, ESLint, licencias) | correcto | `evidence/check.log` |
| `npm run pack:check` | correcto, 71 archivos | `evidence/pack-check.log` |
| Mutación | 51 de 52 eliminadas; la superviviente (`smtp-uncertain-to-next-mx`) es equivalente, porque los errores inciertos llevan además `retryable:false` | `evidence/mutate.log` |
| Concurrencia, reinicio, migración, fuzzing acotado | incluidas en la suite V5 | `tests/resilience.audit.mjs` |
| Interoperabilidad local | DKIM contra `mailauth`, SMTP contra pares locales | suites V3 y producto |
| Actualización desde cada versión | 10 versiones SQLite, 6 PostgreSQL | `evidence/upgrade-history.log` |
| Planes de consulta | sin recorridos completos (33 SQLite, 29 PostgreSQL) | `evidence/explain.json` |
| Instalación limpia del tarball, sin red tras instalar | todo superado; consumidor TypeScript estricto compila | `evidence/clean-install.log` |
| ESLint | 0 errores, 96 advertencias clasificadas | `ESLINT_SECURITY_REVIEW.md` |
| Semgrep 1.189.0 | 1 hallazgo, falso positivo: `fetch` HTTP a `127.0.0.1` en `evidence/clean-install.mjs`. No parsea `export type *` en dos `.d.ts` | `evidence/semgrep.json` |
| Gitleaks 8.30.1 (historial y árbol) | sin secretos | `evidence/gitleaks.log` |
| `npm audit` / SBOM / licencias | 0 vulnerabilidades / CycloneDX / 144 paquetes | `evidence/` |
| Duplicación | 1,69 % | `evidence/jscpd.json` |
| Rendimiento local, 1000 mensajes | cifras orientativas, sin umbral | `evidence/perf.json` |
| CodeQL | **no ejecutado** | — |
| CI remoto | **no ejecutado** | — |
