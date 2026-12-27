# Evidencia de seguridad V4

## Ejecutado

- Node: v22.22.2; npm: 10.9.7 (`evidence/tool-versions.txt`).
- `npm run check`: PASS; 0 errores y 86 advertencias de ESLint Security. El check también confirma sintaxis y licencias.
- Análisis de licencias: 141 paquetes exactos del lockfile; `THIRD_PARTY_NOTICES.md` coincide.
- SBOM CycloneDX generado desde `package-lock.json`: `evidence/sbom.cdx.json`.
- `npm pack --dry-run`: PASS, 57 archivos.
- Las pruebas de producto y tres auditorías originales se ejecutaron en loopback; ver `TEST_RESULTS.md`.

## No ejecutado o no disponible

Semgrep CE, Gitleaks, CodeQL, jscpd, psql y pg_isready no están disponibles. No se conectó CI remoto ni servicio PostgreSQL. `npm audit --offline` solo puede consultar la caché disponible; no verifica advisories actuales del registry y no se presenta como análisis actualizado. Node 24/26 no están instalados.

## Interpretación de advertencias

El resultado ESLint no equivale a cero riesgos: mantiene 86 advertencias y no se revisaron individualmente en V4. No se deshabilitaron reglas ni se excluyeron archivos. Cualquier advertencia no clasificada permanece abierta. Las métricas/hallazgos SAST no demuestran ausencia de vulnerabilidades.

## Riesgos de implementación confirmados

- V4-003: `pe2` y AAD contextual ya implementados; SQLite/unit PASS, PostgreSQL pendiente por infraestructura.
- Los dos cambios PostgreSQL tienen pruebas preparadas, pero no ejecutadas contra PostgreSQL.
- POSTRY-041 y POSTRY-042 no están resueltos.

No se afirma certificación ni cumplimiento completo de ISO/IEC 27001:2022, ISO/IEC 5055:2021, OWASP ASVS 5.0 o NIST SSDF.
