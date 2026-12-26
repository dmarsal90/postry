# Estado del release candidate

## Veredicto actual: NOT_READY

No declarar `READY_FOR_RELEASE` ni cerrar fase 6. Este estado se basa en el commit auditado `334964d54c127eae773303a9f1f87dc9466a26f5` y las pruebas independientes ejecutadas en la rama `fix/independent-security-audit`.

| Criterio | Estado | Evidencia / bloqueo |
|---|---|---|
| Hallazgos críticos | PASS | La auditoría base reportó 0; no se declara ausencia de nuevas vulnerabilidades sin SAST final. |
| Hallazgos HIGH explotables | PASS local | POSTRY-005 se corrigió y la prueba negativa/positiva independiente pasa. No equivale a una auditoría humana final ni a prueba DNS pública. |
| 17 bloqueantes de release | FAIL | 12 están verificados localmente; permanecen 5 abiertos o pendientes (038, 046, 037, 023, 029). |
| Pruebas independientes 37/37 | PASS | 37 pasan, cero fallas y cero omitidas. |
| Suite original | PASS | 28/28 pasan en Node 22.22.2 con PostgreSQL 17.12 y SMTP loopback/STARTTLS. |
| Gates SAST | PENDING | ESLint Security tiene 0 errores y 42 warnings; Semgrep CE 1.189.0 ejecutó p/security-audit + p/nodejs sobre 81 targets sin hallazgos; Gitleaks 8.30.1 no halló leaks. CodeQL y run CI del hash candidato siguen pendientes. |
| npm audit | PASS | 0 advisories para el lockfile actual. |
| Licencias de dependencias | PASS local | 111 paquetes incluidos en notices; aprobación de licencia propia sigue pendiente. |
| Aprobación legal de licencia Postry | PENDING_EXTERNAL | `private: true`, `UNLICENSED`; se requiere aprobación del propietario/legal. |
| SBOM | PASS local | CycloneDX 1.5 generado desde `package-lock.json`, 111 componentes. |
| npm pack | PASS | Dry-run de 53 archivos; instalación offline en prefijo limpio, CLI, SDK y captura SQLite pasan. Evidencia: `DISTRIBUTION_INSTALL.log`. |
| SMTP interoperable público | PENDING_EXTERNAL_VALIDATION | Sin staging público ni DNS/IP/certificados compatibles. |
| Entregabilidad real | PENDING_EXTERNAL_VALIDATION | Sin pruebas con destinatarios reales ni métricas de inbox/reputación. |
| Revisión humana independiente | PENDING_EXTERNAL | No realizada. |
| Merge/publicación | NOT_APPLICABLE | Prohibidos por la instrucción de esta remediación; no se hicieron. |

## Gate para reevaluar

1. Cerrar los bloqueantes pendientes enumerados en `FINDINGS_STATUS.json`, especialmente incertidumbre SMTP, ventana de reintentos y límites/rate limiting.
2. Ejecutar CodeQL y Semgrep en CI sobre un commit exacto, revisar hallazgos y mantener evidencia.
3. Obtener aprobación legal de licencia antes de distribuir.

Las pruebas SMTP públicas y de entregabilidad, junto a la revisión humana independiente, pueden permanecer `PENDING_EXTERNAL_VALIDATION` si no existe infraestructura. Esas ausencias no autorizan declarar entrega pública verificada.
