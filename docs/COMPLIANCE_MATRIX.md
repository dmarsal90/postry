# Matriz de controles y estado de auditoría

Actualizado: 2026-12-26 · HEAD base auditado: `2aef0b88bbeb084436b058b1bd87aea885e09fec` · candidato de trabajo: `fix/independent-security-audit-v4` (sin commit).

## Revisión V4 vigente

El estado vigente del árbol está en [`audit/v4/RELEASE_VERDICT.md`](../audit/v4/RELEASE_VERDICT.md): `NOT_READY`. La tabla histórica de abajo no representa los resultados V4 actuales y no debe usarse como evidencia de cierre. Node 22 local ejecutó 30 pruebas, omitió 8 PostgreSQL; las suites V1/V2 conservan cinco fallas investigadas y V3 omite 26 PostgreSQL. `npm run check` finalizó con 86 advertencias ESLint Security. Semgrep, Gitleaks, CodeQL y PostgreSQL no estuvieron disponibles. POSTRY-041/042 y el AAD contextual continúan abiertos. La evidencia y limitaciones por herramienta están en [`audit/v4/SECURITY_EVIDENCE.md`](../audit/v4/SECURITY_EVIDENCE.md).

Esta matriz no afirma certificación ni conformidad completa con ISO/IEC 27001:2022, ISO/IEC 5055:2021, OWASP ASVS 5.0 o NIST SSDF.

Esta matriz registra controles de ingeniería y hallazgos comprobados. No es certificación ni declaración de conformidad con ISO 27001, ISO 5055, ASVS o NIST SSDF. El estado `NOT_READY` impide interpretar los controles parciales como aprobación de release.

| Área | Referencia | Estado del candidato | Evidencia / hallazgos |
|---|---|---|---|
| Autenticación de API | ASVS V6 | Parcial | API keys con hash, proyecto, permisos, expiración, rotación y revocación. Sin MFA ni rate limiting HTTP. |
| Aislamiento y autorización de remitente | ASVS V8, CWE-862/863 | Parcial | POSTRY-005 pasa: desafío DNS TXT y autorización por tenant/proyecto para remitente, buzón y alias. Falta revalidación de dominio y revisión humana. |
| SPF / DKIM / DMARC | RFC 7208, 6376, 7489 | Parcial | CIDR, PSL, un solo From y bytes originales pasan regresiones; quedan SPF `redirect=`, DKIM simple/todas firmas y DMARC `pct` (011–014). |
| Validación HTTP y disponibilidad | ASVS V2/V16 | Parcial | Prueba de `%zz` SQLite y request-target PostgreSQL pasan; se requiere ampliar límites de cuerpo antes de autenticación (040). |
| SSRF en entrega MX | OWASP SSRF / CWE-918 | Implementado | Filtro de destinos no públicos y conexión fijada a la IP validada; pruebas en `audit/v3/`. |
| Abuso SMTP | ASVS V2, CWE-400/770 | Parcial | Límite RCPT y límite de buffer SMTP verificados; faltan rate limits por IP, cuotas y control de monopolio (018, 023). |
| Persistencia de recepción | ACID / fiabilidad | Parcial | SQLite transaccional; prueba PostgreSQL de destinatarios múltiples ahora pasa. Resultado ambiguo después de DATA no tiene estado durable (015, 029). |
| Retry y recuperación | RFC 5321 §4.5.4.1 | Parcial | Backoff exponencial/jitter SQLite; el test 451 de 11 s pasa. Ventana configurable de 72 h y paridad PostgreSQL no están verificadas (046). |
| Datos en reposo y retención | ISO 27001 A.8.10/A.8.24 | Parcial | Cifrado opcional de cuerpos/MIME, borrado y `purge`. Sin retención automática; metadatos en claro. |
| Backup y restore | ISO 27001 A.8.13 | Parcial | Backup 0600 con SHA-256 verificable; `restore` rechaza journals residuales. Sin backup remoto ni RPO/RTO. |
| SAST | SSDF PW.7 | PENDING | ESLint Security local pasa sin errores; Semgrep CE local pasa 66 reglas sobre 81 targets sin hallazgos; CodeQL no está disponible localmente. Falta CI sobre commit candidato (037). |
| Supply chain / SBOM | SSDF PS.3/PW.4 | Parcial | Lockfile exacto, `npm audit` 0, inventario de 111 paquetes y notices comprobados; falta ejecución CI final. |
| Licencia | ISO 27001 A.5.32 | PENDING_EXTERNAL | Dependencias inventariadas; Postry sigue `UNLICENSED` hasta decisión/aprobación legal (038). |
| Pruebas | SSDF PW.8 | Parcial | Resultados vigentes en `audit/v3/TEST_RESULTS.md`; CI sin ejecutar. |
| Interoperabilidad SMTP pública | SMTP/DNS/TLS | PENDING_EXTERNAL_VALIDATION | No hay staging público. |
| Entregabilidad real | Operación de correo | PENDING_EXTERNAL_VALIDATION | No hay buzones, reputación ni pruebas públicas observadas. |

El detalle individual de los 46 hallazgos, pruebas y riesgos residuales está en [`remediation/FINDINGS_STATUS.json`](remediation/FINDINGS_STATUS.json). La evidencia reproducible está indexada en [`EVIDENCE_INDEX.md`](EVIDENCE_INDEX.md).
