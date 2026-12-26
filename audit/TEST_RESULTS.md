# Resultados

Commit `334964d54c127eae773303a9f1f87dc9466a26f5`. Evidencias en `evidence/334964d/`. Sin correo real; pruebas sin red externa (bubblewrap o contenedores con solo loopback).

| Comprobación | Resultado | Evidencia |
|---|---|---|
| `node --test` + PostgreSQL 17.12, Node 22.13.0 / 22.24.0 / 24.24.0 / 26.15.1 | APROBADO: 24 pasan, 1 omitida (STARTTLS, sin openssl en la imagen) en cada una | test-*.log |
| Suite sin PostgreSQL en host, Node 22.22.2 | APROBADO 20/20, incluye STARTTLS | test-host-starttls.log |
| Cobertura con PostgreSQL (sin la prueba STARTTLS) | líneas 79,8 %, ramas 62,0 % (incluye archivos de test) | coverage-node22-pg.log |
| `npm run check` (solo sintaxis) | APROBADO | check.log |
| `npm pack --dry-run` del commit | APROBADO, 58 archivos | pack-dry.log, tarball-files.txt |
| Instalación limpia, exports, CLI, SMTP local | APROBADO; la captura local no llega al buzón | tarball-smoke.log |
| `npm audit` | 0 vulnerabilidades | npm-audit.json |
| SBOM CycloneDX | GENERADO | sbom.cdx.json |
| Gitleaks (árbol del commit y historial, 26 commits) | sin fugas | salida de consola no conservada |
| Semgrep (javascript, nodejs, security-audit, owasp-top-ten, secrets, github-actions) | 1 hallazgo medio: falta minimum release age en .npmrc | semgrep.json |
| ESLint + security (configuración del auditor) | avisos de complejidad; sin vulnerabilidad confirmada | eslint.json |
| TypeScript checkJs | 97 errores (507 estricto); el proyecto no usa TS | tsc*.log |
| Pruebas de auditoría | 37: 5 pasan, 32 fallan (defectos reproducidos) | audit-tests.log, audit-046.log |
| CodeQL | NOT_EXECUTED: CLI no instalado y sin workflow en el commit | - |
| Escaneo de licencias por paquete | NOT_EXECUTED: solo revisión del inventario documentado | - |
| Fuzzing, carga, fugas de memoria prolongadas, lector de pantalla | NOT_EXECUTED | - |
| S3/MinIO real, proveedores, SMTP público, entregabilidad | NOT_VERIFIED_EXTERNAL | - |

Nota: un primer intento en el host falló 4 pruebas PostgreSQL por un montaje erróneo del socket del auditor; se repitió en contenedores y no es un defecto del proyecto.

## Reproducir
```sh
POSTRY_TEST_POSTGRES_URL=postgres://...desechable node --test --test-concurrency=1 audit/tests/*.audit.mjs
```
Requieren el código del commit auditado. No las recoge `npm test`.
