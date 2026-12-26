# Informe de remediación de auditoría independiente

## Identificación

- Commit auditado por el tercero: `334964d54c127eae773303a9f1f87dc9466a26f5`.
- Rama de trabajo: `fix/independent-security-audit`.
- Estado del árbol: cambios de remediación locales sin merge ni publicación.
- Veredicto: **NOT_READY**.
- Informes y pruebas fuente: `audit/` (preservados sin modificación).
- Resultado independiente actual: **37 PASS / 0 FAIL / 0 SKIP**, 37 pruebas independientes ejecutadas con PostgreSQL 17.12 local aislado (Node 22.22.2).

La auditoría original contó 8 HIGH, 25 MEDIUM, 12 LOW, 1 INFO y 17 bloqueantes. El estado completo, incluidos causa raíz, archivos, prueba, resultado y riesgo residual de cada ID, está en [`FINDINGS_STATUS.json`](FINDINGS_STATUS.json).

## Bloqueantes de release

| ID | Severidad | Estado anterior | Causa raíz | Solución aplicada | Prueba independiente | Resultado actual | Riesgo residual |
|---|---|---|---|---|---|---|---|
| POSTRY-001 | HIGH | Confirmado | CIDR SPF ignorado | Aplicación de prefijos IPv4/IPv6 | POSTRY-001 | FIXED_VERIFIED | Falta suite SPF amplia |
| POSTRY-002 | HIGH | Confirmado | Alineación por dos etiquetas | PSL mediante `tldts` | POSTRY-002 | FIXED_VERIFIED | DNS externo no validado |
| POSTRY-003 | HIGH | Confirmado | DMARC evaluaba solo primer From | Exigir un From con un buzón | control y 2 bypasses | FIXED_VERIFIED | Compatibilidad DMARC completa pendiente |
| POSTRY-004 | HIGH | Confirmado | Namespace mailbox/alias no global | Registro SQLite único y transaccional | SQLite y PostgreSQL | FIXED_VERIFIED | Sin prueba de migración con colisiones preexistentes en PostgreSQL |
| POSTRY-005 | HIGH | Confirmado | No existía prueba de propiedad ni autorización del From por proyecto | Desafío DNS TXT con digest, alcance tenant/proyecto y aplicación en buzones, alias y envío SQLite/PostgreSQL | POSTRY-005 más prueba positiva/negativa local | **FIXED_VERIFIED** | Sin revalidación DNS periódica ni DKIM administrado por dominio |
| POSTRY-008 | HIGH | Confirmado | Pool no observaba error de cliente idle | Manejadores de error de pool | POSTRY-008 contra PostgreSQL | FIXED_VERIFIED | No equivale a prueba de failover real |
| POSTRY-038 | HIGH | Confirmado | Falta licencia aprobada | Se mantiene `UNLICENSED` y privado hasta aprobación | Revisión legal pendiente | PENDING_EXTERNAL | No se puede distribuir |
| POSTRY-046 | HIGH | Confirmado | Retry breve sin ventana larga | Backoff exponencial y jitter en SQLite | POSTRY-046, 451 sostenido | FIXED_PENDING_VALIDATION | Ventana configurable de 72 h y reloj simulado pendientes; paridad PostgreSQL incompleta |
| POSTRY-009 | MEDIUM | Confirmado | Request-target malformado sin manejo robusto | Parseo y errores HTTP protegidos | POSTRY-009 PostgreSQL | FIXED_VERIFIED | Fuzzing HTTP amplio pendiente |
| POSTRY-036 | MEDIUM | Confirmado | npm pack no tenía allowlist | Campo `files`; `docs/remediation/` fuera de tarball | `npm run pack:check` | FIXED_PENDING_VALIDATION | Falta instalación limpia final |
| POSTRY-037 | MEDIUM | Confirmado | No existía evidencia SAST en CI | Workflow configura CodeQL, Semgrep y Gitleaks | Sin ejecución CodeQL/Semgrep del candidato | FIXED_PENDING_VALIDATION | Gate SAST obligatorio sin run remoto |
| POSTRY-006 | MEDIUM | Confirmado | close antes de drenar worker | Drenaje antes de cerrar DB | POSTRY-006 | FIXED_VERIFIED | Caída abrupta cubierta parcialmente por POSTRY-029 |
| POSTRY-007 | MEDIUM | Confirmado | Lease expiraba durante envío | Heartbeat de lease SQLite durante transporte | POSTRY-007 | FIXED_VERIFIED | No se reprodujo lease con varios procesos PostgreSQL |
| POSTRY-015 | MEDIUM | Confirmado | Commit separado por destinatario | Una transacción cubre todo DATA PostgreSQL | POSTRY-015 con fallo inyectado | FIXED_VERIFIED | No se simuló caída durante COMMIT |
| POSTRY-023 | MEDIUM | Confirmado | Sin límites de RCPT ni rate limit | `maxRecipients=100` | POSTRY-023 | FIXED_PENDING_VALIDATION | Rate limit, cuotas y monopolio de conexiones abiertos |
| POSTRY-029 | MEDIUM | Confirmado | No existe estado incierto tras DATA | Sin solución completa | Revisión; no hay reproducción automatizada | **NOT_FIXED** | Entrega duplicada posible en resultado ambiguo |
| POSTRY-030 | MEDIUM | Confirmado | Quickstart omitía tenant | Documentación y ruta local compatibles | POSTRY-030 | FIXED_VERIFIED | Captura no se enruta automáticamente a mailbox |

Cinco bloqueantes permanecen sin cierre suficiente: POSTRY-038 (aprobación legal), POSTRY-046 (ventana de reintentos de referencia de 72 h y reloj simulado), POSTRY-037 (CodeQL del candidato), POSTRY-023 (rate limiting/cuotas) y POSTRY-029 (resultado incierto). Aunque algunos cambios tienen pruebas parciales, la lista de bloqueantes se considera abierta mientras su estado sea `FIXED_PENDING_VALIDATION` o `PENDING_EXTERNAL`.

## Hallazgos restantes y riesgos

- POSTRY-017 ahora consume y encola el borrador en una transacción PostgreSQL; la prueba de cinco llamadas concurrentes produce un solo mensaje.
- POSTRY-025 ahora consulta por separado candidatos queued y leases vencidos. Se adaptó el test independiente para inspeccionar ambas consultas reales; se conserva la exigencia de que EXPLAIN no contenga SCAN ni TEMP B-TREE.
- Los helpers de pruebas independientes preparan dominios sintéticos mediante desafíos DNS inyectados. Se mantuvo intacta la afirmación negativa de POSTRY-005.
- Quedan pendientes SSRF de MX (019), estado durable incierto (029), rate limits/cuotas (023), borrado/retención (026), cifrado/permisos de archivo (027), paridad API PostgreSQL/SQLite (031) y otros hallazgos detallados en el JSON.
- La autorización de Nodemailer transitivo fue explícita por el propietario; `npm ls` observa `nodemailer@11.2.0` compartido por `mailparser` y `smtp-server`. Esto no sustituye la revisión legal de Postry.

## Estado de distribución

`npm audit` informa cero vulnerabilidades; notices y SBOM cubren el lockfile actual. El tarball de 53 archivos se instaló offline en un prefijo limpio y pasó CLI, SDK y SQLite. Postry permanece `private: true` y `UNLICENSED`. No se publica ni se hace merge. Interoperabilidad pública y entregabilidad real quedan `PENDING_EXTERNAL_VALIDATION` por falta de staging.

**Conclusión:** la suite original y los 37 casos independientes pasan. La fase sigue `NOT_READY`: hay bloqueantes obligatorios sin cerrar, falta ejecutar CodeQL/Semgrep para el candidato y no existe aprobación legal. Las validaciones SMTP públicas y de entregabilidad siguen externas y pendientes.
