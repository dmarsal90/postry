# Análisis comparativo

Actualizado 2026-12-26. Referencia indicada por el prompt: Nextmail Engine (`https://nextmail.sh/engine`). No se consultó ni probó el servicio en esta remediación; sus capacidades actuales y cualquier comparación de funcionalidad quedan **sin verificar**. La descripción inicial del prompt no es evidencia independiente.

| Área | Postry actual | Referencia externa | Evidencia |
|---|---|---|---|
| Captura local | SQLite/API local; suite original 26/26 en Node 22.22.2 y PostgreSQL local | No verificado | `docs/remediation/REGRESSION_RESULTS.md` |
| SMTP y autenticación | Motor propio; validación SPF/DMARC/DKIM parcial; las 37 pruebas de auditoría dejan 2 fallas | No verificado | POSTRY-005 y POSTRY-025 fallan |
| PostgreSQL | Store y cola; pruebas independientes para pool, atomicidad y 5xx pasan | No verificado | suite original y `audit/tests/postgres.audit.mjs` |
| Retry | Backoff+jitter SQLite con 451 local que persiste más de 11 s | No verificado | ventana 72 h configurable y paridad todavía pendientes |
| Seguridad/release | `npm audit` 0, Gitleaks sin leaks, licencia `UNLICENSED` | No verificado | CodeQL/Semgrep candidate-run y legal pendientes |
| Interoperabilidad y entregabilidad | No hay staging público ni envíos reales | No verificado | `docs/SMTP_STAGING.md` y `docs/DELIVERABILITY.md` |

No usar esta tabla para afirmar superioridad, madurez o entregabilidad frente a otro producto. Para comparar en el futuro, consultar páginas fechadas y ejecutar pruebas reproducibles propias.
