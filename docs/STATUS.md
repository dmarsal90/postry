# Estado de implementación

Actualizado: 2026-12-26

## Checkpoint

La fase 1 está fusionada en `main` (commit `5c3293f`, PR #2), la fase 2 (commit `410410d`, PR #3), fase 3 (commit `1ee04f3`, PR #4), fase 4 (commit `cbf696b`, PR #5) y fase 5 (commit `b767bea`, PR #6) también están en `main`. La fase 6 está en remediación independiente desde `334964d54c127eae773303a9f1f87dc9466a26f5`, rama `fix/independent-security-audit`. El resultado actual sigue `NOT_READY`: suite original 28/28 y suite independiente 37/37 PASS; permanecen gates de SAST candidato, reintentos largos, estado incierto, control de abuso y aprobación legal. No se ha abierto PR, hecho merge ni publicado. La licencia final, revisión humana y validaciones SMTP públicas continúan pendientes.

## Fase 0

- [x] Estructura, ADR de runtime/SQLite, documentación de producto y arquitectura.
- [x] CI ejecutado en Node 22/24/26.
- [x] `npm audit --audit-level=high` sin vulnerabilidades altas/críticas en el incremento previo.
- [ ] SAST y licencia final revisada pendientes.
- [ ] TypeScript sigue pendiente; el paquete actual usa JavaScript ESM nativo.

## Fase 1 — Paquete local

- [x] SQLite, migraciones, tenants/proyectos, API keys con digest y buzones.
- [x] Cola durable con leases, backpressure, retry y captura local.
- [x] API REST loopback, cliente y CLI.
- [x] Aislamiento, reinicio, idempotencia y persistencia SMTP antes de responder `250`.
- [ ] Cifrado de mensajes/keys, cuotas avanzadas, adjuntos y backup/restore siguen abiertos.

## Fase 2 — SMTP propio

### 1. Validación funcional local

- [x] Transporte SMTP saliente propio con resolución MX; no se usa Nodemailer como cliente de transporte ni un relay de proveedor.
- [x] Receptor SMTP entrante propio basado en `smtp-server`, allowlist de mailboxes y persistencia MIME antes de `250`.
- [x] STARTTLS local con certificado de prueba y rechazo de sesión no cifrada cuando se configura como requerido.
- [x] Firma DKIM RSA-SHA256 y verificación de firma entrante.
- [x] Evaluación SPF de los mecanismos implementados y política/alineación DMARC.
- [x] Rebotes SMTP 5xx, diferidos 4xx, retry persistente y recuperación tras interrupción.
- [x] Estado de entrega por destinatario, eventos persistidos y webhooks HMAC con retry y scope de proyecto.
- [x] Open relay bloqueado por destinatario configurado; las consultas y eventos se filtran por tenant/proyecto.
- [x] Integración con dos instancias independientes de Postry y almacenamiento SQLite local.

### 2. Validación de interoperabilidad pública

- [ ] Pendiente de staging con IP pública, puertos SMTP, DNS y certificado reales. Ninguna prueba local se usa como sustituto.

### 3. Validación de entregabilidad real

- [ ] Pendiente de pruebas externas autorizadas con buzones propios; sin resultados sobre rebotes asíncronos, reputación o inbox placement.

## Gates ejecutados

- `npm test` → 16/16 aprobadas. Incluye instancias Postry separadas en loopback, STARTTLS, DKIM/SPF/DMARC, DSN duplicado, reintento tras interrupción/reinicio, tenant/domain, webhook HMAC con retry y guard de listener público.
- `npm run check` → aprobado.
- `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → aprobado, 41 archivos.
- `npm ci --ignore-scripts` → instalado desde el lockfile.
- Node 22.22.2 emite `ExperimentalWarning` por `node:sqlite`.

## Fase 3 — Buzones y adaptadores

### Validación funcional local

- [x] Persistencia de drafts, edición, scope tenant/proyecto y envío desde draft.
- [x] Alias de buzón resuelto por el receptor SMTP sin abrir relay; los mensajes quedan bajo el mailbox destino.
- [x] Plantillas con variables de texto y escape de HTML.
- [x] Agrupación local inicial por `Message-ID`, `In-Reply-To` y `References` de mensajes entrantes.
- [x] Contratos de métodos para OAuth, SMTP e IMAP; prueba local de aceptación/rechazo de adaptadores.
- [x] Endpoints HTTP y wrappers `PostryClient` para crear/enviar drafts, guardar/renderizar plantillas, aliases y threads.
- [ ] Adaptadores completos OAuth/IMAP y validación con proveedores reales pendientes; no se probaron scopes, renovación/revocación de tokens ni sincronización remota.

### Gates ejecutados

- `npm test` → 17/17 aprobadas. Incluye migración legacy y reinicio con drafts, API/cliente, plantillas, alias entrante, threading y contratos de adaptador; SMTP/HTTP solo usan loopback.
- `npm run check` → aprobado.
- `git diff --check` → aprobado.
- `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → aprobado, 53 archivos.

## Fase 4 — Perfil escalable

### Validación funcional local

- [x] Backup SQLite consistente con `VACUUM INTO`, SHA-256 y permisos de archivo restrictivos.
- [x] Restauración en un directorio limpio con `PRAGMA integrity_check` antes y después; prueba de persistencia de mensajes.
- [x] Cola durable PostgreSQL con dos pools/claimers, `SKIP LOCKED`, retry, lease recovery y aislamiento tenant/proyecto; PostgreSQL 17.12 temporal local.
- [x] Store PostgreSQL asíncrono para tenants/proyectos, API keys, mailboxes y envío durable con inserción del job en una sola transacción.
- [x] Cliente S3 SigV4 con prefijo tenant/proyecto y CRUD contra fixture loopback.
- [x] API HTTP loopback de `PostgresStore` para mensajes, mailboxes, drafts, plantillas, alias, threads, queue y eventos con wrappers existentes `PostryClient`.
- [x] Transporte saliente desde la cola PostgreSQL hacia otra instancia Postry local, con eventos y estado por destinatario.
- [x] Listener SMTP entrante PostgreSQL en loopback; persistencia antes del `250`, alias de mailbox y rechazo de destinatarios desconocidos.
- [x] CLI `init` y `start` aceptan `--backend postgres`; sin transporte saliente configurado, el worker captura localmente.
- [ ] STARTTLS/DKIM/SPF/DMARC del listener PostgreSQL y staging SMTP público pendientes; la implementación completa de autenticación del listener sigue disponible en la fachada SQLite.

### Validación de interoperabilidad de infraestructura

- [x] Cola PostgreSQL verificada contra PostgreSQL 17.12 en un contenedor local temporal, solo enlazado a loopback; CI usa la misma versión.
- [ ] S3/MinIO real pendiente. El fixture loopback valida el protocolo firmado básico, pero no compatibilidad con un proveedor.
- El intento de preparar MinIO local quedó bloqueado por el registro: Docker Hub denegó la imagen y `quay.io` no resolvió DNS. No se modificaron credenciales ni configuración de acceso.

### Validación operativa

- [x] Backup/restore SQLite local probado; faltan cifrado, política de retención, backup remoto, pruebas de fallo/crash y RPO/RTO.
- [x] Runner de benchmark `npm run bench:postgres`; run local PostgreSQL 17.12, 100 jobs/4 workers → enqueue 174.86 jobs/s (p50 4.892 ms, p95 10.603 ms), drain 374.94 jobs/s. Medición puntual; no define SLO.
- [ ] Paridad completa de engine PostgreSQL, multipart uploads y compatibilidad de almacenamiento de objetos pendientes.

Estas validaciones de infraestructura no bloquean el diseño ni el trabajo local de las fases posteriores.

### Gates ejecutados

- `POSTRY_TEST_POSTGRES_URL=… npm test` → 23/23 aprobadas, incluye PostgresStore/cola, SMTP entrante y saliente entre instancias locales, rechazo de relay, S3 loopback y backup/restore SQLite.
- `npm ci --ignore-scripts --offline` → instalado desde el lockfile exacto.
- `npm run check` → aprobado.
- `git diff --check` → aprobado.
- `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → aprobado, 50 archivos; `.env` está excluido.

La interoperabilidad de S3 con un proveedor y las pruebas SMTP públicas/de entregabilidad continúan pendientes y no bloquean la fase siguiente.

## Fase 5 — Dashboard y UX

### Validación funcional local

- [x] Dashboard HTML/CSS/JS optativo servido por la API; consulta mailboxes, mensajes entrantes y cola.
- [x] API key en memoria de página, input enmascarado y desconexión que la elimina; no se usa localStorage/sessionStorage.
- [x] Render seguro con `textContent`, CSP de misma procedencia, `no-store` y `nosniff`.
- [x] `PostryClient.listMailboxes()` y `GET /api/v1/mailboxes` limitados al proyecto de la API key.
- [x] Contrato OpenAPI 3.1 para rutas de salud, mensajes, mailboxes, queue, events, drafts, templates, aliases y threads.
- [x] Ejemplo SDK restringido a una instancia loopback.
- [x] Revisión de semántica HTML, labels, estados anunciados, foco visible, tamaño táctil y responsive.

### Gates ejecutados

- `POSTRY_TEST_POSTGRES_URL=… npm test` → 23/23 aprobadas; prueba de dashboard loopback y aislamiento al listar mailboxes.
- `npm run check` → aprobado; incluye JS del dashboard y ejemplo.
- `git diff --check` → aprobado.
- `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → aprobado, 54 archivos.

La auditoría con lector de pantalla y navegadores externos no se ejecutó en este entorno; no se declara conformidad WCAG certificada.

## Fase 6 — Hardening y release candidate

### Revisión y hardening local

- [x] Revisión de ciclo de vida: `PostgresStore.close()` cierra listeners HTTP y SMTP y workers administrados.
- [x] Se añadió regresión determinista de 128 casos CR/LF para inyección de headers; cada caso debe rechazar sin persistir mensaje.
- [x] Se añadió regresión de apagado del listener API PostgreSQL.
- [x] CI ejecuta `npm audit --audit-level=high` y genera SBOM CycloneDX como artifact en Node 22/24/26.
- [x] Documentación de operación, límites de staging y publicación privada actualizada.
- [x] Revisión técnica de los 29 paquetes fijados: textos/README, MIT/MIT-0/ISC y alternativa MIT de `@zone-eu/mailsplit` documentados.
- [x] Borrador de licencia propietaria con fuente visible; uso comercial requiere autorización previa.
- [x] Desviación de Nodemailer documentada: `smtp-server` y `mailparser` lo importan en runtime, contra la intención de mantenerlo solo en desarrollo.
- [x] Gate SAST definido en [SAST_SETUP.md](SAST_SETUP.md); no se instaló ni ejecutó una herramienta.
- [x] SBOM CycloneDX local reproducido desde el lockfile: 29 componentes.
- [x] `npm pack --dry-run --ignore-scripts` → 58 archivos; se quitó el sandbox temporal y se confirmó que `.env` no entra al paquete.
- [ ] Ejecución y triage SAST sobre el commit candidato pendientes.
- [ ] Revisión independiente por otra persona pendiente.
- [ ] Revisión legal del borrador, titular/contacto/jurisdicción y política de avisos de terceros pendientes.
- [x] Preferencia de licencia propietaria con fuente visible; copia/redistribución y derivados restringidos, y el uso comercial requiere autorización previa.
- [ ] Texto legal final pendiente; el paquete sigue `private: true` y `UNLICENSED`.
- [ ] Decisión arquitectónica sobre Nodemailer transitivo pendiente.

La verificación de fase 6 no está completa. Nodemailer 11.2.0 transitivo está autorizado y `npm audit` no reporta avisos. POSTRY-005, POSTRY-017 y POSTRY-025 pasan sus pruebas independientes; el candidato sigue `NOT_READY` por gates de reintentos largos, resultado SMTP incierto, rate limit/cuotas, SAST del candidato e aprobación legal. El informe por hallazgo está en [docs/remediation/REMEDIATION_REPORT.md](remediation/REMEDIATION_REPORT.md).

### Gates ejecutados en sandbox

- `npm test` en Node 22.22.2, OpenSSL 3.0.22 y PostgreSQL 17.12 → 28/28 aprobadas, 0 omitidas. La suite incluye verificación de dominio y sendDraft atómico en SQLite/PostgreSQL.
- `node --test audit/tests/domain-auth.audit.mjs audit/tests/engine.audit.mjs audit/tests/postgres.audit.mjs` → 37/37 aprobadas, 0 fallidas, 0 omitidas.
- `npm run check` → sintaxis y `licenses:check` pasan; ESLint devuelve 42 warnings y 0 errores. No se suprimieron reglas ni rutas.
- `npm audit --audit-level=low` → 0 vulnerabilidades en 111 paquetes del lockfile.
- `npm run pack:check` → dry-run de 53 archivos; `docs/remediation/` se excluye del paquete.
- Gitleaks v8.30.1 → sin hallazgos en 907,850 bytes de fuente sanitizada ni en 26 commits.
- Semgrep CE 1.189.0 → 66 reglas sobre 81 targets, 0 hallazgos; CodeQL CLI no disponible localmente y falta CI del candidato.
- `git diff --check` → aprobado.
- `npm_config_cache=/scratch/npm-cache npm run pack:check` → aprobado, 55 archivos en el sandbox de pruebas. El dry-run posterior con los documentos de licencia/SAST verificó 58 archivos; `.env` y el sandbox temporal quedaron excluidos.
- SBOM CycloneDX 1.5 desde el lockfile: 111 componentes; el artefacto y su hash se registran en el informe de evidencias.
- `git diff --check` → aprobado.
- Las suites se ejecutaron en contenedor con fuente sanitizada de solo lectura, sin red externa (solo la prueba PostgreSQL tuvo acceso a su red interna aislada), límites de recursos y sin montar `.env`.

## Riesgos y pendientes

- La validación SPF implementa un conjunto acotado de mecanismos; macros, algunas extensiones y casos de dominio organizacional DMARC requieren ampliación antes de exposición amplia.
- No hay rate limiting por IP, política de abuso, DNSBL, escaneo antimalware ni backup/restore verificado.
- Las pruebas locales no acreditan interoperabilidad pública, reputación ni entregabilidad.
- La guía de despliegue está en [SMTP_STAGING.md](SMTP_STAGING.md); todavía no se desplegó una instancia pública.
- POSTRY-005 aplica verificación TXT por proyecto; falta revalidación periódica y DKIM administrado por dominio.
- POSTRY-025 usa consultas candidatas de cola separadas e índices, verificado por EXPLAIN independiente.
