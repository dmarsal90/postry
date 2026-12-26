# Índice de evidencias de remediación

Actualizado: 2026-12-26 · base auditada `334964d54c127eae773303a9f1f87dc9466a26f5` · rama `fix/independent-security-audit`.

Los logs del auditor original se preservan sin cambios en `audit/evidence/334964d/`. Los resultados de abajo corresponden al árbol de trabajo de remediación y están descritos en `docs/remediation/`.

| Gate / artefacto | Resultado observado | Evidencia / alcance |
|---|---|---|
| Suite original | PASS: 28/28 | `npm test`, Node 22.22.2/OpenSSL 3.0.22 y PostgreSQL 17.12 aislado. Incluye STARTTLS, migraciones y verificación de dominios. Log: `remediation/ORIGINAL_SUITE.log`. |
| Suite independiente | PASS: 37/37 | `node --test audit/tests/domain-auth.audit.mjs audit/tests/engine.audit.mjs audit/tests/postgres.audit.mjs`, PostgreSQL 17.12; cero fallas/omitidas. Log: `remediation/INDEPENDENT_AUDIT_TESTS.log`. |
| Sintaxis + ESLint Security + licencias | PASS con warnings ESLint | `npm run check`: 0 errores / 42 warnings de seguridad estática en el árbol completo; licencias verificadas contra 111 paquetes del lockfile. |
| `npm audit` | PASS: 0 vulnerabilidades | `npm audit --audit-level=low`, lockfile actual, npm 10.9.7. |
| Gitleaks fuente | PASS: sin leaks | v8.30.1, 907,850 bytes de fuente sanitizada; sin `.env` ni secretos montados. |
| Gitleaks historial | PASS: sin leaks | v8.30.1, 26 commits del repo. |
| `npm pack --dry-run` | PASS local; distribución no aprobada | Lista blanca `files`; `docs/remediation/` fuera del tarball. `private: true` y `UNLICENSED` se mantienen. |
| SBOM CycloneDX | generado desde lockfile | CycloneDX 1.5; inventario de 111 componentes. El archivo está junto al reporte de remediación. |
| Semgrep CE | PASS local | 1.189.0; `p/security-audit` + `p/nodejs`, 66 reglas sobre 81 targets, 0 findings, incluyendo `test/` y `audit/tests/` y sin paths ignorados. CI fija 1.190.0 y falta su run sobre commit candidato. |
| CodeQL | PENDING | CLI no instalado. Workflow configura JavaScript/TypeScript y `security-extended`; falta resultado CI del candidato. |
| Revisión humana | PENDING_EXTERNAL | No se ha realizado una segunda auditoría humana independiente. |
| Licencia de Postry | PENDING_EXTERNAL | Revisión/aprobación del propietario y legal; paquete `UNLICENSED`. |
| SMTP público / entregabilidad | PENDING_EXTERNAL_VALIDATION | No existe infraestructura staging pública; no se enviaron correos reales. |

## Reproducción aislada

Las pruebas se ejecutaron en contenedor Node 22.22.2 con fuente sanitizada de solo lectura y límites de recursos. El sandbox no tenía salida de red; las pruebas PostgreSQL se conectaron exclusivamente a una red interna Docker aislada. No se montó `.env`.

Comandos:

```sh
npm test
node --test audit/tests/domain-auth.audit.mjs audit/tests/engine.audit.mjs audit/tests/postgres.audit.mjs
npm run check
npm run pack:check
npm audit --audit-level=low
```

Resultados, hallazgos y limitaciones: [`remediation/REGRESSION_RESULTS.md`](remediation/REGRESSION_RESULTS.md) y [`remediation/SECURITY_EVIDENCE.md`](remediation/SECURITY_EVIDENCE.md).
