# Evidencia de seguridad

## Identificador del código

- Base auditada: commit `334964d54c127eae773303a9f1f87dc9466a26f5`.
- Rama candidata: `fix/independent-security-audit`.
- Estado: árbol de trabajo aún sin commit final. Las herramientas locales se ejecutaron sobre una copia saneada de este árbol; el gate de CodeQL debe repetirse sobre un hash candidato.

## Herramientas disponibles y resultados

| Herramienta | Versión | Reglas/configuración | Hallazgos / severidad | Corrección / riesgo residual |
|---|---|---|---|---|
| ESLint | 10.17.0 | `eslint .`, configuración `eslint.config.js`, plugin `eslint-plugin-security` 4.2.1 (recommended) | 42 warnings, 0 errors; advertencias de object injection, non-literal filesystem paths y unsafe regex. No se clasificó ninguna como vulnerabilidad explotable en esta pasada. | Sin reglas desactivadas ni archivos excluidos. Queda triage manual de las 42 advertencias; no declarar PASS de SAST por el resultado de ESLint solo. |
| Gitleaks | 8.30.1 | `dir --redact` sobre fuente sanitizada y `git --redact` sobre historia | 0 leaks; fuente 907,850 bytes y 26 commits históricos. | Evidencia de fuente en `GITLEAKS_SOURCE.json`/`.log`; historial previo en `GITLEAKS_HISTORY.json`. Los informes no contienen valores de secretos. La copia de entrada excluyó `.env`. |
| npm audit | npm 10.9.7 | `npm audit --audit-level=low` contra el lockfile | 0 advisories, severidad 0. | Volver a ejecutar al cambiar lockfile o antes de distribuir. |
| Inventario/licencias | script del repo, Node 22.22.2 | Recorrido de dependencias del `package-lock.json` y comparación de notices | 111 paquetes; `licenses:check` pasa. `nodemailer@11.2.0` es transitivo y deduplicado desde `mailparser` y `smtp-server`. | Postry sigue `UNLICENSED`; aprobación legal externa pendiente. |
| CycloneDX | `npm sbom` incluido en npm 10.9.7 | `--package-lock-only --sbom-format=cyclonedx` | SBOM 1.5; 111 componentes. | SBOM representa lockfile, no ejecución real ni hallazgos SAST. |
| Semgrep CE | 1.189.0 (imagen local) | `p/security-audit`, `p/nodejs`, `--no-git-ignore --metrics=off --error`; la copia saneada incluyó `.semgrepignore` para volver a incluir `test/` y `audit/tests/`; no define exclusiones | 66 reglas sobre 81 targets, 0 hallazgos, 0 blocking, sin paths ignorados. | CI fija 1.190.0 y falta su run sobre commit candidato. El finding histórico de minimum release age en `.npmrc` no se modificó ni se declara cerrado. |
| CodeQL | CLI no instalado localmente | Workflow configura JavaScript/TypeScript, query suite `security-extended` | Sin resultado del candidato. | PENDING: necesita ejecución GitHub Actions y revisión de findings. |

## Reglas y workflow

El workflow `.github/workflows/ci.yml` contiene jobs separados para CodeQL, Semgrep CE, Gitleaks, `npm audit`, SBOM, notices y pruebas Node 22/24/26. El job de Semgrep se ejecuta con `--metrics=off --error`. Las acciones externas están fijadas por SHA. Esta configuración todavía no es evidencia de que los jobs hayan pasado.

El `.npmrc` actual conserva `ignore-scripts=true`, `fund=false` y `audit=false` por defecto; el gate de CI invoca `npm audit` explícitamente. La recomendación histórica de fijar edad mínima de publicación permanece sin cerrar porque npm 10.9.7 local no ofreció un control de edad verificado en esta ejecución.

## Riesgos residuales observados

- POSTRY-005: PASS; dominio con desafío DNS TXT y alcance de proyecto aplicado antes de createMailbox, createAlias y send en SQLite/PostgreSQL.
- POSTRY-017: PASS; envío/consumo de draft PostgreSQL atómico y prueba concurrente (5 llamadas) produce un único mensaje.
- POSTRY-025: PASS; consultas separadas de candidatos de cola indexadas, sin SCAN ni TEMP B-TREE. El test se adaptó al cambio SQL documentado y mantiene las mismas condiciones.
- POSTRY-019: no se bloquean MX que resuelven a direcciones privadas.
- POSTRY-029: no hay persistencia de estado de entrega incierta tras DATA.
- ESLint Security mantiene 42 warnings sin supresión; deben revisarse contra el contexto del código.
- Semgrep CE local pasó sobre los 81 targets; CodeQL y ejecución CI del candidato siguen pendientes.
- No hay revisión humana independiente, licencia aprobada ni staging público.
