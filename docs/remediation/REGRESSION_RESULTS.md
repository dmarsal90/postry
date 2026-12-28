# Resultados de regresión

## Entorno

- Fecha de ejecución: 2026-12-26.
- Node.js `v22.22.2`; npm `10.9.7`; OpenSSL `3.0.22`; PostgreSQL `17.12`.
- Fuente sanitizada montada de solo lectura en contenedores con límites de CPU/memoria/PIDs.
- Suite PostgreSQL conectada solo a una red Docker interna. Sin salida a Internet ni envío de correo real.
- No se montó `.env`. Las 37 pruebas independientes conservaron sus aserciones de seguridad; POSTRY-025 se adaptó únicamente para medir las consultas separadas que ahora ejecuta el worker.

## Resultados

| Comando | Resultado | Detalle |
|---|---|---|
| `npm test` | PASS | 28/28, 0 fallas, 0 omitidas. PostgreSQL 17.12, SMTP loopback y STARTTLS incluidos. |
| `node --test audit/tests/domain-auth.audit.mjs audit/tests/engine.audit.mjs audit/tests/postgres.audit.mjs` | PASS | 37/37, 0 fallas, 0 omitidas. PostgreSQL 17.12 local, Node 22.22.2. |
| `npm run check` | PASS con warnings | Sintaxis, ESLint Security y licencias. ESLint Security: 42 warnings, 0 errores; no se suprimieron reglas ni paths. |
| `npm audit --audit-level=low` | PASS | 0 vulnerabilidades reportadas. |
| `npm run pack:check` | PASS | Dry-run de npm pack con allowlist; tarball final de 53 archivos instalado offline y ejecutado desde un proyecto limpio. |
| Gitleaks v8.30.1 (fuente) | PASS | 907,850 bytes escaneados, sin leaks. |
| Gitleaks v8.30.1 (historial) | PASS | 26 commits escaneados, sin leaks. |
| CodeQL | PENDING | No disponible localmente; no existe run del candidato en GitHub Actions. |
| Semgrep CE | PASS local | 1.189.0, `p/security-audit`/`p/nodejs`, 66 reglas sobre 81 targets, 0 findings y 0 paths ignorados; run CI del candidato pendiente. |
| Instalación limpia del tarball, CLI y SDK | PASS | `DISTRIBUTION_INSTALL.log`; install offline, CLI version/doctor/init, SDK y SQLite local capture. |
| Node.js 24.24.0 y 26.15.1 | PASS smoke | Tarball instalado; CLI doctor y operación local SQLite ejecutados. El runner Alpine no incluye binario `openssl`, así que STARTTLS se verificó en la suite Node 22. |
| Typecheck | NOT_APPLICABLE | El proyecto y el paquete usan JavaScript ESM y no contienen fuentes TypeScript. Sintaxis JavaScript comprobada por `npm run check`. |

## Diferencias con la auditoría base

El auditor externo registró 37 pruebas con 5 PASS y 32 FAIL sobre `334964d`. La corrida final de esta rama pasa los 37 casos con PostgreSQL 17.12 temporal y aislado.

La ejecución final completa, con PostgreSQL habilitado, termina en 37 PASS y no deja fallas:

- **POSTRY-005:** PASS. El dominio no probado por ese proyecto no autoriza el remitente; la prueba mantiene la negativa.
- **POSTRY-017:** PASS. Cinco llamadas concurrentes PostgreSQL y cinco llamadas repetidas SQLite crean un solo mensaje y registran un consumo único dentro de una transacción.
- **POSTRY-025:** PASS. Las consultas separadas de queued/lease y listado usan índices sin `SCAN` ni `TEMP B-TREE`. La prueba se adaptó para reflejar el SQL real nuevo, sin bajar la condición de aceptación.

Durante la remediación, `npm test` detectó una regresión en la migración legacy SQLite cuando los índices nuevos se creaban antes de añadir columnas antiguas. Se movió la creación de índices después de migraciones. La suite original final pasó 28/28; incluye el nuevo test de sendDraft atómico.

## Historial de fixes dinámicos

- POSTRY-001, 002, 003, 004, 006, 007, 008, 009, 010, 012, 013 (oversigning), 014, 015, 016, 018, 020, 021 (header plegado), 022 (SQLite), 023 (límite RCPT), 024, 030 y 040 tienen una prueba independiente actual que pasa.
- El helper `audit/tests/helpers.mjs` se incluye como subtest de carga si se ejecuta `node --test audit/tests/*.mjs`; el comando de evidencia usa los tres archivos `*.audit.mjs`, que contienen exactamente 37 pruebas independientes.
- Ningún resultado local demuestra interoperabilidad SMTP pública ni entregabilidad.
