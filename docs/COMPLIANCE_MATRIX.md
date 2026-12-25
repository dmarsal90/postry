# Matriz preliminar de controles

No es una declaración de cumplimiento ni una SoA. Referencias: ISO/IEC 27001:2022, ISO/IEC 5055:2021, OWASP ASVS 5.0 y NIST SSDF. Los identificadores se mantienen internos hasta mapearlos contra fuentes autorizadas.

| ID interno | Fuente/versión | Riesgo | Control | Implementación | Test | Evidencia | Estado | Responsable | Revisión |
|---|---|---|---|---|---|---|---|---|---|
| SEC-01 | ASVS 5.0 (mapeo pendiente) | API no autorizada | Token aleatorio, hash y scope proyecto | Parcial en SQLite | clave revocada y scope cruzado | `test/postry.test.js` | partial | equipo Postry | 2026-12-25 |
| SEC-02 | ASVS 5.0 (mapeo pendiente) | SQL injection | parámetros de consulta | SQLite statements preparados | suite mínima | `src/index.js` | partial | equipo Postry | 2026-12-25 |
| SEC-03 | ISO 27001:2022 (mapeo organizativo pendiente) | pérdida de datos | backups consistentes y restore drill | no implementado | no ejecutado | `docs/BACKUP_RESTORE.md` | not_started | propietario | pendiente |
| SEC-04 | ASVS 5.0 (mapeo pendiente) | open relay / pérdida SMTP | allowlist RCPT, STARTTLS opt-in público y persistencia antes de 250 | receptor + transporte SMTP propio, SPF/DKIM/DMARC | instancias independientes Postry en loopback | `test/postry.test.js` | partial; interoperabilidad pública pendiente | equipo Postry | 2026-12-25 |
| CODE-01 | ISO/IEC 5055:2021 | defectos de software | análisis estático y revisión | solo sintaxis Node disponible | `npm run check` | `docs/STATUS.md` | partial | equipo Postry | 2026-12-25 |
| SS-01 | NIST SSDF (versión/mapeo pendiente) | supply chain | lockfile, SCA, SBOM, CI | no completo | no ejecutado | `docs/EVIDENCE_INDEX.md` | not_started | equipo Postry | pendiente |
