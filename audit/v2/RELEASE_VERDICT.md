# Veredicto — segunda auditoría

HEAD `334964d54c127eae773303a9f1f87dc9466a26f5` + cambios sin commit · manifiesto SHA-256 `da7776e67456652789d8fbdb200f2cc48a476577219baae086921534552506ce` · 2026-12-26

## NOT_READY

Tampoco es READY_FOR_LOCAL_BETA_ONLY: el flujo local por CLI no funciona (V2-018), DKIM no es interoperable (V2-016) y hay fallos HIGH de aislamiento y disponibilidad.

### Bloqueantes de seguridad
- V2-001 secuestro de dominios entre tenants · V2-002 ReDoS remoto sin autenticar · POSTRY-003 DMARC evitable · POSTRY-023 sin límites de abuso · POSTRY-008 caída del proceso con PostgreSQL

### Bloqueantes de código (corrección y pérdida/duplicación de correo)
- V2-016 y POSTRY-013 DKIM · V2-018 y POSTRY-030 modo local · POSTRY-046 reintentos < 72 h · POSTRY-029 duplicados en estado incierto · POSTRY-007 duplicados en PostgreSQL · V2-008, POSTRY-020 y POSTRY-032 mensaje que nunca sale

POSTRY-005 queda marcado como bloqueante por sus regresiones (V2-001 y V2-018), no por la autorización en sí.

### Bloqueantes de infraestructura
- POSTRY-037: los cambios no están en ningún commit, así que CI (tests, CodeQL, Semgrep, Gitleaks) nunca se ha ejecutado sobre ellos. Verificar además que el plan de GitHub permite CodeQL en este repositorio (según mi conocimiento, los privados requieren GitHub Code Security; no comprobado).

### Bloqueantes legales
- POSTRY-038: sin licencia aprobada.

### Validaciones externas pendientes (no sustituibles por pruebas locales)
- SMTP público, STARTTLS con terceros, DNS real, entregabilidad, proveedores, S3 real, revisión humana independiente.

| Área | Veredicto |
|---|---|
| Motor SMTP | NOT_READY |
| Aislamiento multi-tenant | NOT_READY (V2-001) |
| Seguridad | NOT_READY |
| Arquitectura | READY_FOR_LOCAL_BETA_ONLY (backends divergentes) |
| SQLite | READY_FOR_LOCAL_BETA_ONLY (integridad y recuperación verificadas) |
| PostgreSQL | NOT_READY |
| API y SDK | NOT_READY |
| Integraciones con proveedores | NOT_READY (no implementadas) |
| Pruebas | NOT_READY (verde sin cubrir lo anterior) |
| Empaquetado | READY_FOR_LOCAL_BETA_ONLY |
| Licencias | NOT_READY |
| Entregabilidad pública | INSUFFICIENT_EVIDENCE |
