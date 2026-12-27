# Índice de evidencias

Actualizado: 2026-12-27. El candidato V4 está en `fix/independent-security-audit-v4`, sobre HEAD `2aef0b88bbeb084436b058b1bd87aea885e09fec` más cambios sin commit. Identidad reproducible del árbol de archivos: `audit/v4/evidence/CANDIDATE_ID.txt` y `candidate-files.sha256`. Git no permitió crear checkpoint porque el índice está en solo lectura.

| Gate | Resultado V4 | Evidencia |
|---|---|---|
| Producto Node 22 | 34 PASS, 0 FAIL, 9 SKIP | `audit/v4/evidence/product-final.log`; ocho PostgreSQL, uno gate CI |
| Auditoría V1 original intacta | 27 PASS, 3 FAIL, 7 SKIP | `audit/v4/evidence/v1-final.log` |
| Auditoría V2 original intacta | 38 PASS, 2 FAIL, 11 SKIP | `audit/v4/evidence/v2-final.log`; snapshot `334964d` temporal para migración |
| Auditoría V3 original intacta | 137 PASS, 0 FAIL, 26 SKIP | `audit/v4/evidence/v3-final.log` |
| Cifrado contextual | 4 PASS en SQLite; PG omitido | `test/vault.test.js`, `mutation-aad-context.log` |
| Check, ESLint Security y licencias | PASS; 0 errores, 86 advertencias | `audit/v4/evidence/check-final.log` |
| Paquete seco | PASS, 57 archivos | `audit/v4/evidence/pack-final.log` |
| SBOM CycloneDX | Generado desde lockfile | `audit/v4/evidence/sbom.cdx.json` |
| Integridad de auditorías protegidas | SHA-256 coincide | `audit/v4/evidence/protected-audit-hashes.log` |
| PostgreSQL / Semgrep / Gitleaks / CodeQL | No ejecutados | Herramientas/servicio no disponibles; ver `SECURITY_EVIDENCE.md` |
| npm audit offline | Sin advisories en caché; no consulta fresca | `audit/v4/evidence/npm-audit-offline.json` |

V1/V2 no están en PASS total. Los tres fixtures DKIM cuestionados solo se consideran superseded donde la prueba V3 corregida demuestra equivalencia conforme. No se envió correo real ni se accedió a SMTP público. El veredicto continúa `NOT_READY`.

### V4 empaquetado local

- `audit/v4/evidence/tarball-smoke.log`: CLI y SDK del tarball extraído; captura SQLite local. Las dependencias se enlazaron desde el workspace.
- `audit/v4/evidence/tarball-install.log`: instalación npm offline bloqueada por dependencia ausente en caché; no equivale a instalación limpia.
- `audit/v4/evidence/tarball-artifact.sha256`: identidad del tarball probado.
