# Reclasificación de los 30 PENDING_EXTERNAL_VALIDATION de V4

La mayoría estaban pendientes porque V4 no tenía PostgreSQL. V5 los ejecutó contra PostgreSQL 17.12 en un contenedor aislado.

| Dependencia real | Hallazgos |
|---|---|
| INTERNAL_CODE | 0 |
| LOCAL_ENVIRONMENT | 28 |
| PUBLIC_INFRASTRUCTURE | 2 |
| LEGAL | 0 |
| HUMAN_REVIEW | 0 |

| Hallazgo | Severidad | Dependencia | Estado V5 | Evidencia principal | Residual |
|---|---|---|---|---|---|
| POSTRY-005 | HIGH | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-005 a tenant cannot send as a domain it has not proven [PASS] | DNS público real sin probar. |
| POSTRY-008 | HIGH | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-008 PostgreSQL pool survives a dropped idle connection [PASS] | — |
| POSTRY-046 | HIGH | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-046 a temporary 451 is not turned into a permanent bounce within seconds [PASS] | Comportamiento ante MX reales sin probar. |
| POSTRY-037 | MEDIUM | PUBLIC_INFRASTRUCTURE | PENDING_EXTERNAL_VALIDATION | .github/workflows/ci.yml define CodeQL, Semgrep y Gitleaks; no se ha ejecutado sobre el candidato (sin push autorizado). | — |
| POSTRY-015 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-015 PostgreSQL inbound multi-recipient storage is atomic [PASS] | — |
| POSTRY-016 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-016 PostgreSQL: a 550 on every recipient ends as bounced without retries [PASS] | — |
| POSTRY-017 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-017 PostgreSQL: concurrent sendDraft sends once [PASS] | — |
| POSTRY-021 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-021 a DSN with a folded Content-Type is recognised [PASS] | Sin lista de supresión (declarada no soportada). |
| POSTRY-023 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-023 inbound RCPT per transaction is capped [PASS] | La cuota es por proyecto, no por buzón. |
| POSTRY-029 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | La prueba histórica V2 entrega a loopback sin allowPrivateMx. Sustituta: V3 «POSTRY-029 (direct, opted-in loopback)». | — |
| POSTRY-024 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v1: POSTRY-024 the worker drains a backlog faster than one job per poll interval [PASS] | — |
| POSTRY-025 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | evidence/explain.json: 33 sentencias SQLite y 29 PostgreSQL sin recorrido completo; test «answered through an index». | — |
| POSTRY-026 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: deleting frees the address and stays inside the project [PASS] | La retención no es automática: se invoca purge. |
| POSTRY-027 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v2: POSTRY-027 database files are not readable by other users [PASS] | Direcciones y asuntos en claro. |
| POSTRY-028 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | suite: PostgreSQL queue claims jobs across independent workers and enforces scope and leases [PASS] | — |
| POSTRY-032 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: a job that keeps killing its worker is eventually failed [PASS] | — |
| POSTRY-033 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | evidence/upgrade-history.log: actualización desde las 10 versiones anteriores del almacenamiento. | — |
| POSTRY-044 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: webhooks are signed with a timestamp and a stale signature is rejected [PASS] | Un destino y solo loopback. |
| POSTRY-045 | LOW | PUBLIC_INFRASTRUCTURE | PENDING_EXTERNAL_VALIDATION | 0 pruebas omitidas en local (evidence/tests/) y CI falla sin PostgreSQL; el workflow no se ha ejecutado en remoto. | — |
| V2-015 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v2: V2-015 PostgreSQL: sendDraft reuses an idempotency key like send() and SQLite do [PASS] | — |
| V3-008 | HIGH | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: SIGKILL between DATA and the reply leaves the message uncertain, never resent [PASS] | — |
| V3-009 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: SIGKILL between DATA and the reply leaves the message uncertain, never resent [PASS] | — |
| V3-011 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: a DSN is applied only when it carries the token of that message [PASS] | — |
| V3-012 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: a deferred recipient is still retried after 40 attempts inside the window [PASS] | — |
| V3-013 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: a partly accepted message that exhausts its retries ends as partial_bounce [PASS] | — |
| V3-018 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: a captured message appears in the recipient mailbox [PASS] | — |
| V3-022 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | v3: postgres: an authenticated DSN updates the message and a forged one does not [PASS] | — |
| V4-001 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | suite: PostgreSQL local capture enforces the project storage quota across concurrent workers [PASS] | — |
| V4-002 | MEDIUM | LOCAL_ENVIRONMENT | FIXED_VERIFIED | suite: PostgreSQL webhook dispatch releases database locks while the endpoint is slow [PASS] | — |
| V4-003 | LOW | LOCAL_ENVIRONMENT | FIXED_VERIFIED | suite: PostgreSQL encryption upgrades pe1 and rejects ciphertext moved between fields [PASS] | — |

## Lo que sigue dependiendo de terceros

- Infraestructura pública: CI remoto y CodeQL (POSTRY-037, POSTRY-045), SMTP público, DNS real, entregabilidad y proveedores.
- Legal: licencia de distribución (POSTRY-038).
- Revisión humana independiente: gate de release, no asociado a un hallazgo.
