# Matriz de controles y estado de auditoría

Actualizado: 2026-12-26 · commit base auditado: `334964d54c127eae773303a9f1f87dc9466a26f5` · candidato actual: rama `fix/independent-security-audit`.

Esta matriz registra controles de ingeniería y hallazgos comprobados. No es certificación ni declaración de conformidad con ISO 27001, ISO 5055, ASVS o NIST SSDF. El estado `NOT_READY` impide interpretar los controles parciales como aprobación de release.

| Área | Referencia | Estado del candidato | Evidencia / hallazgos |
|---|---|---|---|
| Autenticación de API | ASVS V6 | Parcial | API keys con hash, scope de proyecto y revocación disponible; expiración y scopes granulares pendientes (028). |
| Aislamiento y autorización de remitente | ASVS V8, CWE-862/863 | Parcial | POSTRY-005 pasa: desafío DNS TXT y autorización por tenant/proyecto para remitente, buzón y alias. Falta revalidación de dominio y revisión humana. |
| SPF / DKIM / DMARC | RFC 7208, 6376, 7489 | Parcial | CIDR, PSL, un solo From y bytes originales pasan regresiones; quedan SPF `redirect=`, DKIM simple/todas firmas y DMARC `pct` (011–014). |
| Validación HTTP y disponibilidad | ASVS V2/V16 | Parcial | Prueba de `%zz` SQLite y request-target PostgreSQL pasan; se requiere ampliar límites de cuerpo antes de autenticación (040). |
| SSRF en entrega MX | OWASP SSRF / CWE-918 | FAIL | No hay filtrado de destinos MX/IP privados ni conexión fijada a IP validada (019). |
| Abuso SMTP | ASVS V2, CWE-400/770 | Parcial | Límite RCPT y límite de buffer SMTP verificados; faltan rate limits por IP, cuotas y control de monopolio (018, 023). |
| Persistencia de recepción | ACID / fiabilidad | Parcial | SQLite transaccional; prueba PostgreSQL de destinatarios múltiples ahora pasa. Resultado ambiguo después de DATA no tiene estado durable (015, 029). |
| Retry y recuperación | RFC 5321 §4.5.4.1 | Parcial | Backoff exponencial/jitter SQLite; el test 451 de 11 s pasa. Ventana configurable de 72 h y paridad PostgreSQL no están verificadas (046). |
| Datos en reposo y retención | ISO 27001 A.8.10/A.8.24 | FAIL | Sin cifrado; permisos de archivo y retención/borrado integral pendientes (026, 027). |
| Backup y restore | ISO 27001 A.8.13 | Parcial | Backup SQLite local existente; checksum esperado y rechazo de WAL/SHM residual no implementados (034). |
| SAST | SSDF PW.7 | PENDING | ESLint Security local pasa sin errores; Semgrep CE local pasa 66 reglas sobre 81 targets sin hallazgos; CodeQL no está disponible localmente. Falta CI sobre commit candidato (037). |
| Supply chain / SBOM | SSDF PS.3/PW.4 | Parcial | Lockfile exacto, `npm audit` 0, inventario de 111 paquetes y notices comprobados; falta ejecución CI final. |
| Licencia | ISO 27001 A.5.32 | PENDING_EXTERNAL | Dependencias inventariadas; Postry sigue `UNLICENSED` hasta decisión/aprobación legal (038). |
| Pruebas | SSDF PW.8 | Parcial | Suite original 28/28 y 37/37 pruebas independientes pasan con PostgreSQL 17.12 y Node 22.22.2; el tarball pasó smoke SQLite en Node 24.24.0 y 26.15.1; quedan otros gates obligatorios. |
| Interoperabilidad SMTP pública | SMTP/DNS/TLS | PENDING_EXTERNAL_VALIDATION | No hay staging público. |
| Entregabilidad real | Operación de correo | PENDING_EXTERNAL_VALIDATION | No hay buzones, reputación ni pruebas públicas observadas. |

El detalle individual de los 46 hallazgos, pruebas y riesgos residuales está en [`remediation/FINDINGS_STATUS.json`](remediation/FINDINGS_STATUS.json). La evidencia reproducible está indexada en [`EVIDENCE_INDEX.md`](EVIDENCE_INDEX.md).
