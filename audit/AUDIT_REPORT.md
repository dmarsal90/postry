# Informe de auditoría — Postry 0.1.0

## 1. Identificación

- Rama `feat/phase-6-hardening-rc`, commit `334964d54c127eae773303a9f1f87dc9466a26f5`, 2026-12-26. Se auditó `git archive` de ese commit.
- Al empezar, sin rastrear: `.env` (solo una variable `MAILPIT_URL`, valor no leído), `pnpm-lock.yaml`, `pnpm-workspace.yaml`.
- **Durante la auditoría otro proceso modificó el árbol** (CI con CodeQL/Semgrep/Gitleaks, ESLint, script y avisos de licencias, `package.json`, lockfile, `.gitignore`, `.npmignore`). Esos cambios **no están auditados**.
- Herramientas: Node 22.13.0 / 22.22.2 / 22.24.0 / 24.24.0 / 26.15.1, npm 10.9.7, PostgreSQL 17.12, Semgrep 1.189.0, Gitleaks 8.30.1, ESLint 9 + eslint-plugin-security, TypeScript 5, jscpd, bubblewrap/Docker sin red.
- Método: revisión manual de todo `src/`, `bin/`, `dashboard/`, pruebas y documentos; ejecución aislada; reproducción dinámica. Un solo auditor (IA), sin segunda revisión humana.

### Estado funcional

| Capacidad | Estado |
|---|---|
| Captura local, cola SQLite, idempotencia, backup | Completa (con hallazgos) |
| Receptor SMTP y entrega directa MX, STARTTLS | Parcial |
| SPF / DKIM / DMARC | Parcial y con fallos de seguridad |
| PostgreSQL | Parcial: sin SPF/DKIM/DMARC, DSN ni webhooks |
| S3 | Cliente aislado, no integrado |
| Drafts, alias, plantillas, hilos | Completa básica |
| OAuth, IMAP, Gmail, Graph | Simulada (solo forma del adaptador) / no implementada |
| Adjuntos, ARC, submission, supresión, Redis | No implementada |

## 2. Arquitectura
No es hexagonal ni separa Domain/Application/Infrastructure: `index.js` (1120 líneas) y `postgres-store.js` mezclan reglas, SQL, HTTP y SMTP. Inyección de dependencias limitada (pool, fetch, resolver). Sin ciclos. SQLite es el valor por defecto y no exige PostgreSQL, Redis, MinIO ni Docker (verificado instalando el tarball). Node sin Bun. `docs/ARCHITECTURE.md` promete una extracción de puertos que no se ha hecho.

## 3. Motor SMTP
Puede recibir y entregar por MX sin proveedor (verificado en loopback). **No es aún un motor autónomo apto para Internet**: reintentos de segundos (046), autenticación defectuosa (001-003, 010-014), sin límites de abuso (023), sin verificación de dominios (005). No hay SMTP AUTH entrante (AUTH deshabilitado). Entrega pública: NOT_VERIFIED_EXTERNAL.

## 4-6. Seguridad y persistencia
Sólido: claves de 256 bits guardadas como SHA-256, filtros por tenant/proyecto en lecturas, FK compuestas, WAL con `synchronous=FULL`, commit antes del `250`, consultas parametrizadas, recuperación de leases. Débil: autorización de direcciones (004, 005), disponibilidad (008, 009, 018, 022, 023), datos en reposo (027), retención (026), índices (025). RBAC, scopes, OAuth y rotación de claves maestras no existen.

## 7. Integraciones
Ninguna integración con proveedor verificada ni implementada. S3 y adaptadores: solo fixtures locales. PostgreSQL: servidor real local.

## 8. API, SDK y CLI
Autorización por endpoint correcta salvo lo indicado; `/health` y dashboard públicos en loopback. Sin paginación; contrato divergente (031). SDK JavaScript sin tipos (no hay SDK TypeScript). CLI `version`, `doctor`, `init`, `start` verificados desde el tarball; `domain-check` no se ejecutó contra DNS real y con `--dkim-selector` antes del dominio toma el selector como dominio (revisión).

## 9. Calidad (indicadores, no evaluación formal ISO 5055)
- Security: hallazgos 001-005. Reliability: 006-009, 015-017, 046. Performance: 024, 025. Maintainability: 042.
- ESLint: 33 funciones con complejidad >12 (máx. 94), 7 funciones largas, 1 bloque vacío; los avisos `detect-object-injection`/`unsafe-regex`/`fs-filename` se revisaron sin confirmar ninguno.
- jscpd: 25 clones, 6,21 % de líneas. checkJs: 97 errores (507 en estricto), esperables en JS sin JSDoc.

## 10. Comparativa con Nextmail Engine
Fuente: páginas del fabricante `nextmail.sh/engine` y `/features/*`, leídas el 2026-12-26 mediante un subagente de lectura web; no se probó el producto ni se leyó su repositorio o licencia.

| Área | Nextmail Engine (documentado) | Postry (verificado) |
|---|---|---|
| Runtime | Bun, un proceso, SQLite | Node, SQLite; PostgreSQL opcional |
| Envío | DKIM por dominio, reintentos hasta 72 h, lista de supresión | Un DKIM global, ~5 intentos en segundos, sin supresión |
| Recepción | SPF, DKIM, DMARC, ARC | SPF/DKIM/DMARC parciales, sin ARC |
| Adjuntos / tracking | Documentados | No |
| SDK | Mismo SDK que su nube | Cliente JS sin tipos |
| Madurez declarada | "new"; DKIM/DMARC comprobados con Gmail y Outlook; inbox placement y carga pendientes | Sin ninguna prueba pública |

Ventajas de Postry: corre en Node, scoping tenant/proyecto, backend PostgreSQL, drafts/alias/plantillas/hilos (no mencionados en la página del engine, lo que no prueba su ausencia). Ninguna mejora de entrega o autenticación demostrada frente a Nextmail. Riesgo de escalabilidad: SQLite síncrono en el event loop, sin índices, un job por sondeo, MIME completo duplicado por destinatario.

## 11. Empaquetado y cadena de suministro
Tarball del commit: 58 archivos, sin secretos ni bases; instala limpio (31 entradas en `npm ls`, incluida la raíz), los 7 exports cargan, CLI y SMTP local funcionan. `npm audit`: 0. SBOM generado. Gitleaks: sin fugas en árbol ni en 26 commits. Sin scripts de instalación propios; `ignore-scripts=true` en `.npmrc` del repo. CI del commit: permisos `contents: read`, acciones fijadas por SHA, sin SAST. Licencias de dependencias: según `docs/DEPENDENCY_REVIEW.md`, no re-verificadas paquete a paquete.


## 12. Hallazgos

CRITICAL: 0 · HIGH: 8 · MEDIUM: 25 · LOW: 12 · INFO: 1

| ID | Sev. | Estado | Bloquea | Componente | Título |
|---|---|---|---|---|---|
| POSTRY-001 | HIGH | CONFIRMED | sí | SPF | SPF ignora el prefijo CIDR de ip4/ip6 |
| POSTRY-002 | HIGH | CONFIRMED | sí | DMARC (dominio organizacional) | Alineación DMARC entre dominios no relacionados bajo sufijos públicos |
| POSTRY-003 | HIGH | CONFIRMED | sí | Receptor SMTP SQLite (DMARC) | DMARC p=reject se esquiva con dos direcciones en From |
| POSTRY-004 | HIGH | CONFIRMED | sí | Buzones/alias (SQLite y PostgreSQL) | Otro tenant puede romper la entrega a una dirección ajena |
| POSTRY-005 | HIGH | CONFIRMED | sí | Autorización de dominios y remitentes | Sin verificación de dominio ni de remitente autorizado |
| POSTRY-008 | HIGH | CONFIRMED | sí | PostgreSQL (pool) | El proceso muere al caerse una conexión inactiva de PostgreSQL |
| POSTRY-038 | HIGH | CONFIRMED | sí | Licencia | No hay licencia de distribución aprobada |
| POSTRY-046 | HIGH | CONFIRMED | sí | Reintentos salientes | Errores temporales se convierten en rebote definitivo en segundos |
| POSTRY-009 | MEDIUM | CONFIRMED | sí | API PostgreSQL | Una request-target malformada tumba la API sin autenticación |
| POSTRY-036 | MEDIUM | CONFIRMED | sí | Empaquetado | Sin lista blanca "files": npm pack incluye lo que haya en el árbol |
| POSTRY-037 | MEDIUM | CONFIRMED | sí | Gate SAST | El commit auditado no tiene SAST en CI |
| POSTRY-006 | MEDIUM | CONFIRMED | sí | Ciclo de vida / entrega | close() durante un envío provoca reenvío tras reiniciar |
| POSTRY-007 | MEDIUM | CONFIRMED | sí | Cola / leases | Una entrega más lenta que su lease se envía dos veces |
| POSTRY-010 | MEDIUM | CONFIRMED | no | DMARC | DMARC ignora sp= (y pct=) |
| POSTRY-011 | MEDIUM | CONFIRMED | no | SPF | Resultados SPF no conformes |
| POSTRY-013 | MEDIUM | CONFIRMED | no | DKIM | DKIM falla con oversigning y con canonicalización distinta de relaxed/relaxed |
| POSTRY-014 | MEDIUM | CONFIRMED | no | DKIM / MIME entrante | El cuerpo se convierte a UTF-8 antes de verificar DKIM |
| POSTRY-015 | MEDIUM | CONFIRMED | sí | Receptor SMTP PostgreSQL | Recepción multi-destinatario no atómica |
| POSTRY-016 | MEDIUM | CONFIRMED | no | Rebotes PostgreSQL | Rechazo permanente 5xx se reintenta y acaba como failed |
| POSTRY-017 | MEDIUM | CONFIRMED | no | Drafts | sendDraft concurrente envía varias veces |
| POSTRY-018 | MEDIUM | CONFIRMED | no | Cliente SMTP saliente | Buffer sin límite ante respuestas del peer |
| POSTRY-019 | MEDIUM | CONFIRMED | no | Entrega directa | Entrega directa sin filtro de destinos internos |
| POSTRY-020 | MEDIUM | CONFIRMED | no | Generación MIME | Cabeceras salientes no conformes |
| POSTRY-021 | MEDIUM | CONFIRMED | no | DSN / rebotes asíncronos | Rebotes asíncronos ignorados o falsificables |
| POSTRY-022 | MEDIUM | CONFIRMED | no | Plantillas | Amplificación de memoria al renderizar plantillas |
| POSTRY-023 | MEDIUM | CONFIRMED | sí | Receptor SMTP (abuso) | Sin límites de abuso en recepción |
| POSTRY-029 | MEDIUM | CONFIRMED | sí | Estados de entrega | Sin estado de entrega incierta; resultados por destinatario no atómicos |
| POSTRY-030 | MEDIUM | CONFIRMED | sí | Documentación / onboarding | El inicio rápido del README falla y el ejemplo no muestra mensajes |
| POSTRY-024 | MEDIUM | CONFIRMED | no | Workers | Un job por cada intervalo de sondeo |
| POSTRY-025 | MEDIUM | CONFIRMED | no | SQLite | Faltan índices para cola y listados |
| POSTRY-026 | MEDIUM | CONFIRMED | no | Datos / API | Sin borrado, retención ni paginación |
| POSTRY-027 | MEDIUM | CONFIRMED | no | Datos en reposo | Cuerpos y MIME sin cifrar; permisos solo por directorio |
| POSTRY-031 | MEDIUM | CONFIRMED | no | Contrato API | OpenAPI y API real divergen |
| POSTRY-035 | LOW | CONFIRMED | no | Repositorio | .env no estaba en .gitignore |
| POSTRY-012 | LOW | CONFIRMED | no | DKIM | Se acepta una firma que no cubre From |
| POSTRY-028 | LOW | CONFIRMED | no | API keys | Sin expiración, scopes, rotación ni revocación desde CLI/API |
| POSTRY-032 | LOW | SUSPECTED | no | Cola | El re-claim por lease vencido ignora maxAttempts |
| POSTRY-033 | LOW | CONFIRMED | no | Migraciones | Migraciones sin control real de versión |
| POSTRY-034 | LOW | SUSPECTED | no | Backup/restore | restore no verifica checksum ni ficheros -wal residuales |
| POSTRY-039 | LOW | CONFIRMED | no | Dependencias | Nodemailer en runtime contra AGENTS.md |
| POSTRY-040 | LOW | CONFIRMED | no | API HTTP | Entradas malformadas devuelven 500; se lee el cuerpo antes de autenticar |
| POSTRY-041 | LOW | CONFIRMED | no | Documentación | Documentos desactualizados |
| POSTRY-042 | LOW | CONFIRMED | no | Arquitectura / mantenibilidad | Sin separación por capas; lógica duplicada entre backends; sin tipos |
| POSTRY-044 | LOW | CONFIRMED | no | Webhooks | Firma sin timestamp; solo loopback y un destino |
| POSTRY-045 | LOW | CONFIRMED | no | Pruebas | Las pruebas omiten casos y se saltan en silencio |
| POSTRY-043 | INFO | CONFIRMED | no | Alcance funcional | Funciones pedidas no implementadas |

### POSTRY-001 — SPF ignora el prefijo CIDR de ip4/ip6
**HIGH · CONFIRMED · P0 · bloquea** — SPF

- Archivos: `src/domain-auth.js:69-80`
- Descripción: La expresión separa el /24 en un grupo aparte y la rama ip4/ip6 solo mira el argumento, así que todo rango se compara como /32 (o /128).
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-001": 192.0.2.55 contra ip4:192.0.2.0/24 da fail.
- Impacto: Correo legítimo falla SPF; si el dominio depende de SPF para DMARC con p=reject, Postry responde 550 y el correo se pierde.
- CWE / control: CWE-697 / RFC 7208 §5.6
- Recomendación: Aplicar cidr4/cidr6 capturados en la rama ip4/ip6.

### POSTRY-002 — Alineación DMARC entre dominios no relacionados bajo sufijos públicos
**HIGH · CONFIRMED · P0 · bloquea** — DMARC (dominio organizacional)

- Archivos: `src/domain-auth.js:125`, `src/domain-auth.js:139-145`, `src/index.js:973`
- Descripción: El dominio organizacional se calcula como las dos últimas etiquetas: attacker.co.uk alinea con victim.co.uk. listenSmtp no exige organizationalDomain para escuchar en público.
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-002" (result=pass, spfAligned=true).
- Impacto: Suplantación que pasa DMARC en co.uk, com.ar, com.es, co.ve, etc.
- CWE / control: CWE-290 / RFC 7489 §3.2
- Recomendación: Usar la Public Suffix List (la dependencia transitiva tlds no es una PSL; fijar una librería PSL) o implementar DNS Tree Walk de DMARCbis.

### POSTRY-003 — DMARC p=reject se esquiva con dos direcciones en From
**HIGH · CONFIRMED · P0 · bloquea** — Receptor SMTP SQLite (DMARC)

- Archivos: `src/index.js:1035-1046`
- Descripción: Solo se evalúa parsed.from.value[0]. Con "From: a@atacante, ceo@victima" se evalúa el dominio del atacante. Si no hay dirección From, DMARC ni se ejecuta.
- Evidencia: audit/tests/domain-auth.audit.mjs "a second From address" (mensaje almacenado, dmarc=none).
- Impacto: Correo suplantado se acepta y se entrega al buzón como accepted.
- CWE / control: CWE-290 / RFC 7489 §6.6.1
- Recomendación: Rechazar (550) mensajes sin exactamente una cabecera From con una sola dirección cuando verifyDmarc está activo.

### POSTRY-004 — Otro tenant puede romper la entrega a una dirección ajena
**HIGH · CONFIRMED · P0 · bloquea** — Buzones/alias (SQLite y PostgreSQL)

- Archivos: `src/index.js:239-261`, `src/postgres-store.js:170-199`
- Descripción: createMailbox solo comprueba mailboxes, no mailbox_aliases. En PostgreSQL además createAlias no comprueba mailboxes (dos índices únicos independientes). La dirección queda duplicada y RCPT exige exactamente una coincidencia.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-004" (SQLite: 550 en el alias de la víctima); audit/tests/postgres.audit.mjs "POSTRY-004".
- Impacto: Cualquier API key de otro tenant provoca 550 permanente para el correo entrante de la víctima: denegación dirigida y pérdida de correo.
- CWE / control: CWE-863, CWE-694 / ASVS V8 (autorización)
- Recomendación: Espacio de nombres único para direcciones (una tabla addresses o comprobación cruzada dentro de la misma transacción/constraint) en ambos backends, con migración que detecte duplicados.

### POSTRY-005 — Sin verificación de dominio ni de remitente autorizado
**HIGH · CONFIRMED · P0 · bloquea** — Autorización de dominios y remitentes

- Archivos: `src/index.js:239-261`, `src/index.js:369-404`, `src/index.js:529`, `src/postgres-store.js:170-181`
- Descripción: Cualquier API key puede enviar con cualquier From (firmado con la única clave DKIM del transporte, si existe) y registrar como mailbox cualquier dirección de cualquier dominio que nadie haya reclamado antes.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-005"; inspección: no existe modelo de dominios.
- Impacto: En uso multi-tenant: suplantación entre tenants y captura del correo entrante de un dominio ajeno. En uso mono-tenant el riesgo depende de quién tenga la clave.
- CWE / control: CWE-862, CWE-346 / ASVS V8; requisito de propiedad de dominio
- Recomendación: Modelo de dominios verificados por DNS (TXT) por tenant/proyecto; exigirlo en send, sendDraft, createMailbox y createAlias; DKIM por dominio. Si se decide producto mono-tenant, documentarlo y no anunciar aislamiento entre tenants.

### POSTRY-008 — El proceso muere al caerse una conexión inactiva de PostgreSQL
**HIGH · CONFIRMED · P0 · bloquea** — PostgreSQL (pool)

- Archivos: `src/postgres-store.js:49`, `src/postgres-queue.js:14`
- Descripción: No se registra pool.on("error"); node-postgres emite error en clientes inactivos y Node lo trata como excepción no capturada.
- Evidencia: audit/tests/postgres.audit.mjs "POSTRY-008": pg_terminate_backend tumba el proceso.
- Impacto: Un reinicio o failover de PostgreSQL detiene API, SMTP y worker.
- CWE / control: CWE-248 / ISO 5055 Reliability
- Recomendación: Registrar pool.on("error") (sin volcar datos) cuando el pool es propio y documentarlo para pools inyectados.

### POSTRY-038 — No hay licencia de distribución aprobada
**HIGH · CONFIRMED · P0 · bloquea** — Licencia

- Archivos: `package.json`, `docs/LICENCIA_PROPIETARIA_BORRADOR.md`
- Descripción: private:true, UNLICENSED y sin LICENSE. El borrador prohíbe ejecutar y copiar, incompatible con distribuir un paquete instalable.
- Evidencia: package.json; el borrador; tarball-files.txt.
- Impacto: npm no publicará y los usuarios no tendrían derecho de uso.
- CWE / control: - / Cumplimiento
- Recomendación: Decidir licencia, revisión legal, incluir LICENSE y avisos de terceros.

### POSTRY-046 — Errores temporales se convierten en rebote definitivo en segundos
**HIGH · CONFIRMED · P0 · bloquea** — Reintentos salientes

- Archivos: `src/index.js:573-579`, `src/index.js:600-601`, `src/postgres-store.js:46`, `src/postgres-store.js:555-562`
- Descripción: Retardo fijo de 1 s y 5 intentos por defecto, sin backoff. Cualquier greylisting o caída breve agota los intentos.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-046": bounced tras 6 s de respuestas 451.
- Impacto: Pérdida de mensajes ya aceptados por la API.
- CWE / control: CWE-703 / RFC 5321 §4.5.4.1 (reintentar varios días)
- Recomendación: Backoff exponencial con jitter y ventana total de días (configurable); conservar el mensaje para reenvío manual.

### POSTRY-009 — Una request-target malformada tumba la API sin autenticación
**MEDIUM · CONFIRMED · P0 · bloquea** — API PostgreSQL

- Archivos: `src/postgres-store.js:679`
- Descripción: new URL() se ejecuta fuera de try dentro del handler async.
- Evidencia: audit/tests/postgres.audit.mjs "POSTRY-009": GET //[ provoca TypeError no capturado.
- Impacto: Cualquier proceso o usuario local (o remoto si se pone un proxy delante) detiene el servicio.
- CWE / control: CWE-248, CWE-20 / ASVS V16
- Recomendación: Envolver el parseo y responder 400; añadir un catch global al handler en ambos backends.

### POSTRY-036 — Sin lista blanca "files": npm pack incluye lo que haya en el árbol
**MEDIUM · CONFIRMED · P0 · bloquea** — Empaquetado

- Archivos: `package.json`, `.npmignore`
- Descripción: En el árbol de trabajo (con cambios concurrentes ajenos) el pack llegó a 454 archivos, 393 de .phase6-sandbox con logs de npm. El commit limpio produce 58 archivos sin secretos pero incluye tests, AGENTS.md, CI y el borrador de licencia.
- Evidencia: evidence/334964d/pack-realtree.json y pack-dry.log.
- Impacto: Riesgo de publicar datos locales o secretos.
- CWE / control: CWE-538 / SSDF PS.3
- Recomendación: Añadir "files" en package.json y comprobar el listado en CI.

### POSTRY-037 — El commit auditado no tiene SAST en CI
**MEDIUM · CONFIRMED · P0 · bloquea** — Gate SAST

- Archivos: `.github/workflows/ci.yml`, `docs/SAST_SETUP.md`
- Descripción: El gate está definido pero no configurado ni ejecutado en 334964d. En esta auditoría se ejecutó Semgrep localmente (1 hallazgo); CodeQL no.
- Evidencia: evidence/334964d/semgrep.json.
- Impacto: Gate obligatorio sin evidencia.
- CWE / control: - / SSDF PW.7
- Recomendación: Fusionar el workflow y conservar una ejecución revisada sobre el commit candidato.

### POSTRY-006 — close() durante un envío provoca reenvío tras reiniciar
**MEDIUM · CONFIRMED · P1 · bloquea** — Ciclo de vida / entrega

- Archivos: `src/index.js:186`, `src/index.js:1112-1116`, `src/index.js:517-594`
- Descripción: close() marca closed=true antes de esperar a los workers; completeJob llama a #assertOpen y lanza después de que el peer ya aceptó.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-006": job=processing con 1 envío realizado.
- Impacto: Correo duplicado en despliegues y apagados.
- CWE / control: CWE-696 / ISO 5055 Reliability
- Recomendación: Drenar workers antes de marcar cerrado, o no exigir estado abierto en las escrituras de cierre de un job en vuelo.

### POSTRY-007 — Una entrega más lenta que su lease se envía dos veces
**MEDIUM · CONFIRMED · P1 · bloquea** — Cola / leases

- Archivos: `src/index.js:406-441`, `src/index.js:534-541`, `src/postgres-queue.js:49-72`
- Descripción: No hay renovación de lease; 30 s por defecto frente a hasta 100 destinatarios con timeout de 10 s por comando.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-007": 2 entregas.
- Impacto: Duplicados con varios workers o procesos (caso previsto para PostgreSQL).
- CWE / control: CWE-362 / Idempotencia de entrega
- Recomendación: Heartbeat de lease durante la entrega y persistir cada destinatario aceptado en cuanto responde el peer.

### POSTRY-010 — DMARC ignora sp= (y pct=)
**MEDIUM · CONFIRMED · P1 · no bloquea** — DMARC

- Archivos: `src/domain-auth.js:131-135`
- Descripción: Los subdominios heredan p= en lugar de sp=.
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-010".
- Impacto: Se aceptan suplantaciones de subdominios con p=none; sp=reject.
- CWE / control: CWE-290 / RFC 7489 §6.3
- Recomendación: Aplicar sp cuando el registro viene del dominio organizacional.

### POSTRY-011 — Resultados SPF no conformes
**MEDIUM · CONFIRMED · P1 · no bloquea** — SPF

- Archivos: `src/domain-auth.js:62-68`, `src/domain-auth.js:105`, `src/domain-auth.js:12`
- Descripción: Sin coincidencia devuelve permerror (debe ser neutral); IPv4 mapeada en IPv6 no coincide con ip4; redirect= se evalúa antes que los mecanismos posteriores.
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-011" (dos casos); redirect por revisión.
- Impacto: Resultados de autenticación erróneos.
- CWE / control: CWE-697 / RFC 7208 §4.7, §6.1
- Recomendación: Corregir los tres casos y añadir la suite openspf.

### POSTRY-013 — DKIM falla con oversigning y con canonicalización distinta de relaxed/relaxed
**MEDIUM · CONFIRMED · P1 · no bloquea** — DKIM

- Archivos: `src/dkim.js:28-37`, `src/dkim.js:73`
- Descripción: Una cabecera listada en h= pero ausente lanza error; solo se acepta relaxed/relaxed y la primera firma.
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-013"; el resto por revisión.
- Impacto: Correo legítimo falla DKIM y puede ser rechazado por DMARC.
- CWE / control: CWE-347 / RFC 6376 §3.4, §5.4
- Recomendación: Tratar ausentes como cadena vacía, soportar simple, evaluar todas las firmas.

### POSTRY-014 — El cuerpo se convierte a UTF-8 antes de verificar DKIM
**MEDIUM · CONFIRMED · P1 · no bloquea** — DKIM / MIME entrante

- Archivos: `src/index.js:1040`
- Descripción: raw.toString("utf8") altera bytes 8-bit no UTF-8.
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-014": body_hash_mismatch.
- Impacto: Correo legítimo latin1/binario falla DKIM.
- CWE / control: CWE-172 / RFC 6376
- Recomendación: Verificar sobre Buffer.

### POSTRY-015 — Recepción multi-destinatario no atómica
**MEDIUM · CONFIRMED · P1 · bloquea** — Receptor SMTP PostgreSQL

- Archivos: `src/postgres-store.js:339-350`
- Descripción: Una transacción por destinatario; si falla el segundo se responde 451 con el primero ya confirmado.
- Evidencia: audit/tests/postgres.audit.mjs "POSTRY-015".
- Impacto: El reintento del remitente duplica mensajes.
- CWE / control: CWE-662 / ACID
- Recomendación: Una sola transacción para todos los destinatarios, como en SQLite.

### POSTRY-016 — Rechazo permanente 5xx se reintenta y acaba como failed
**MEDIUM · CONFIRMED · P1 · no bloquea** — Rebotes PostgreSQL

- Archivos: `src/postgres-store.js:531-600`
- Descripción: error.retryable=false no se usa; el job se reencola con todos los destinatarios ya rebotados; smtpTransport.maxAttempts se ignora.
- Evidencia: audit/tests/postgres.audit.mjs "POSTRY-016": estado queued tras 550.
- Impacto: Estados falsos (failed en vez de bounced/partial_bounce) y reintentos inútiles.
- CWE / control: CWE-703 / RFC 5321 §4.2.1
- Recomendación: Compartir la máquina de estados con SQLite.

### POSTRY-017 — sendDraft concurrente envía varias veces
**MEDIUM · CONFIRMED · P1 · no bloquea** — Drafts

- Archivos: `src/postgres-store.js:237-247`, `src/index.js:329-337`
- Descripción: Leer, encolar y borrar son operaciones separadas (en SQLite tampoco comparten transacción).
- Evidencia: audit/tests/postgres.audit.mjs "POSTRY-017": 5 mensajes con 5 llamadas.
- Impacto: Doble clic o reintento HTTP envía duplicados.
- CWE / control: CWE-362 / Idempotencia
- Recomendación: Borrar el draft (DELETE ... RETURNING) y encolar en la misma transacción.

### POSTRY-018 — Buffer sin límite ante respuestas del peer
**MEDIUM · CONFIRMED · P1 · no bloquea** — Cliente SMTP saliente

- Archivos: `src/smtp-transport.js:21-37`
- Descripción: Se acumula todo hasta un salto de línea; el timeout es de inactividad.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-018": 24 MiB aceptados sin salto de línea.
- Impacto: Un MX hostil (dominio elegido por el remitente) agota memoria/CPU.
- CWE / control: CWE-400, CWE-770 / ASVS V4
- Recomendación: Limitar línea y respuesta total (p. ej. 64 KiB) y fijar plazo absoluto por sesión.

### POSTRY-019 — Entrega directa sin filtro de destinos internos
**MEDIUM · CONFIRMED · P1 · no bloquea** — Entrega directa

- Archivos: `src/smtp-transport.js:178-208`
- Descripción: Los MX que apuntan a loopback, redes privadas o link-local se usan tal cual; si hay auth configurado se enviaría a cualquier MX.
- Evidencia: Revisión de código; la propia suite entrega por modo directo a un MX 127.0.0.1.
- Impacto: SSRF SMTP hacia la red interna a partir del dominio del destinatario.
- CWE / control: CWE-918 / OWASP SSRF
- Recomendación: Resolver y bloquear rangos no públicos (con opt-in para pruebas), conectar a la IP validada, ignorar auth en modo directo.

### POSTRY-020 — Cabeceras salientes no conformes
**MEDIUM · CONFIRMED · P1 · no bloquea** — Generación MIME

- Archivos: `src/mime.js:3-25`
- Descripción: To y Subject no se pliegan (línea de 2692 octetos), palabras codificadas >75 caracteres y direcciones no ASCII convertidas en encoded-word sin SMTPUTF8.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-020" (dos casos).
- Impacto: MTAs rechazan o desfiguran el mensaje.
- CWE / control: CWE-838 / RFC 5322 §2.1.1, RFC 2047, RFC 6531
- Recomendación: Plegar cabeceras, trocear encoded-words, rechazar local-part no ASCII o negociar SMTPUTF8.

### POSTRY-021 — Rebotes asíncronos ignorados o falsificables
**MEDIUM · CONFIRMED · P1 · no bloquea** — DSN / rebotes asíncronos

- Archivos: `src/dsn.js:2`, `src/index.js:714-745`, `src/postgres-store.js:331-352`
- Descripción: Un Content-Type plegado no se reconoce; el backend PostgreSQL no procesa DSN. Un codestinatario conoce el ID del mensaje y puede falsificar el estado de otro (SUSPECTED).
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-021"; resto por revisión.
- Impacto: Rebotes reales no registrados; sin lista de supresión.
- CWE / control: CWE-20, CWE-345 / RFC 3464
- Recomendación: Parsear el DSN por partes MIME, exigir remitente nulo y VERP, implementar en PostgreSQL y añadir supresión.

### POSTRY-022 — Amplificación de memoria al renderizar plantillas
**MEDIUM · CONFIRMED · P1 · no bloquea** — Plantillas

- Archivos: `src/index.js:352-367`, `src/postgres-store.js:263-280`
- Descripción: No se limita el tamaño del resultado.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-022": 200 MB desde una plantilla de 10 KB y una variable de 100 KB.
- Impacto: Un usuario autenticado agota la memoria del proceso.
- CWE / control: CWE-400, CWE-789 / ASVS V2
- Recomendación: Calcular y limitar el tamaño antes de sustituir (p. ej. 1 MiB); usar solo propiedades propias.

### POSTRY-023 — Sin límites de abuso en recepción
**MEDIUM · CONFIRMED · P1 · bloquea** — Receptor SMTP (abuso)

- Archivos: `src/index.js:978-1011`, `src/postgres-store.js:309-325`
- Descripción: Sin tope de RCPT (150 aceptados y 150 copias del MIME), sin rate limit por IP, sin cuotas; 20 conexiones globales monopolizables por un solo cliente.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-023".
- Impacto: Agotamiento de disco y denegación de servicio en un listener público.
- CWE / control: CWE-770 / ASVS V2 (anti-automatización)
- Recomendación: Tope de RCPT, conexiones y tasa por IP, cuota por buzón y timeouts.

### POSTRY-029 — Sin estado de entrega incierta; resultados por destinatario no atómicos
**MEDIUM · CONFIRMED · P1 · bloquea** — Estados de entrega

- Archivos: `src/index.js:528-595`, `src/postgres-store.js:531-600`
- Descripción: Si la conexión cae tras enviar DATA y antes del 250 se reintenta sin marcar incertidumbre. En modo directo los aceptados se guardan al final del bucle y las actualizaciones no van en una transacción.
- Evidencia: Revisión de código.
- Impacto: Duplicados tras caída del proceso; estados inconsistentes.
- CWE / control: CWE-367 / Requisito de idempotencia/estado incierto
- Recomendación: Marcar el destinatario como in_flight antes de DATA, estado uncertain si no llega respuesta, y transacción por resultado.

### POSTRY-030 — El inicio rápido del README falla y el ejemplo no muestra mensajes
**MEDIUM · CONFIRMED · P1 · bloquea** — Documentación / onboarding

- Archivos: `README.md:12-23`, `README.es.md`, `examples/local-mailbox.mjs:12-22`
- Descripción: createProject({tenantId:"local"}) sin crear el tenant lanza "tenant not found". La captura local no llega a ningún buzón, así que el ejemplo y el dashboard quedan vacíos.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-030"; evidence/334964d/tarball-smoke.log (mailbox messages after capture: 0).
- Impacto: Primer uso roto.
- CWE / control: CWE-1059 / Calidad de distribución
- Recomendación: Corregir el snippet, ejecutarlo en CI y aclarar o implementar el enrutado de la captura local.

### POSTRY-024 — Un job por cada intervalo de sondeo
**MEDIUM · CONFIRMED · P2 · no bloquea** — Workers

- Archivos: `src/index.js:625-655`, `src/postgres-store.js:362-385`
- Descripción: El worker duerme 250 ms también cuando hay cola: techo aproximado de 4 mensajes/s por worker en SQLite.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-024": 4 de 20 en 1 s.
- Impacto: Escalabilidad muy limitada.
- CWE / control: CWE-1049 / ISO 5055 Performance
- Recomendación: Reprogramar de inmediato mientras haya trabajo, con concurrencia configurable.

### POSTRY-025 — Faltan índices para cola y listados
**MEDIUM · CONFIRMED · P2 · no bloquea** — SQLite

- Archivos: `src/index.js:65-115`
- Descripción: Solo hay índices de buzones; claim y listados hacen SCAN con B-TREE temporal.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-025" (EXPLAIN QUERY PLAN).
- Impacto: Degradación lineal con el volumen; bloquea el event loop (SQLite es síncrono).
- CWE / control: CWE-1067 / ISO 5055 Performance
- Recomendación: Migración 6 con índices sobre jobs, messages, inbound_messages, delivery_events y api_keys(digest ya es único; consultar por digest).

### POSTRY-026 — Sin borrado, retención ni paginación
**MEDIUM · CONFIRMED · P2 · no bloquea** — Datos / API

- Archivos: `src/index.js:665-673`
- Descripción: No hay operaciones para eliminar mensajes, correo entrante, buzones o tenants; los listados solo admiten limit<=100 sin cursor.
- Evidencia: Revisión de código y OpenAPI.
- Impacto: Crecimiento indefinido, datos antiguos inaccesibles y sin forma de atender un borrado de datos personales.
- CWE / control: CWE-459 / ISO 27001 A.8.10
- Recomendación: Borrado por recurso, política de retención y paginación por cursor.

### POSTRY-027 — Cuerpos y MIME sin cifrar; permisos solo por directorio
**MEDIUM · CONFIRMED · P2 · no bloquea** — Datos en reposo

- Archivos: `src/index.js:62-64`, `src/index.js:1100-1109`
- Descripción: La base queda 0644 dentro de un directorio 0700; el backup se crea con el umask antes del chmod. Sin cifrado ni rotación de claves (limitación ya documentada).
- Evidencia: ls de postry-data (postry.sqlite -rw-r--r--); revisión de código.
- Impacto: Quien acceda al fichero o a una copia lee todo el correo.
- CWE / control: CWE-312, CWE-276 / ISO 27001 A.8.24
- Recomendación: chmod 0600 al crear la base, crear el backup con umask restrictivo y definir cifrado.

### POSTRY-031 — OpenAPI y API real divergen
**MEDIUM · CONFIRMED · P2 · no bloquea** — Contrato API

- Archivos: `docs/openapi.yaml`, `src/index.js:665-673`, `src/postgres-store.js:658-760`
- Descripción: Event devuelve payload en vez de data; Message hereda status enum [queued]; Template name 200 vs 100; PostgreSQL responde 202 a duplicados, 500 (no 409) a buzón repetido y crea drafts con id desconocido (SQLite 404); faltan 400/413/503.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-031"; resto por revisión.
- Impacto: Clientes generados fallan.
- CWE / control: CWE-440 / OpenAPI 3.1
- Recomendación: Alinear y añadir prueba de contrato contra ambos backends.

### POSTRY-035 — .env no estaba en .gitignore
**LOW · CONFIRMED · P1 · no bloquea** — Repositorio

- Archivos: `.gitignore`
- Descripción: En 334964d .env aparece como no rastreado. .gitignore se modificó durante la auditoría (cambio ajeno, no verificado).
- Evidencia: git status inicial.
- Impacto: Riesgo de commit de secretos.
- CWE / control: CWE-538 / SSDF PS.1
- Recomendación: Ignorar .env y .env.*.

### POSTRY-012 — Se acepta una firma que no cubre From
**LOW · CONFIRMED · P2 · no bloquea** — DKIM

- Archivos: `src/dkim.js:73`
- Descripción: h= sin from se valida; x= (caducidad) y longitud mínima de clave no se comprueban.
- Evidencia: audit/tests/domain-auth.audit.mjs "POSTRY-012".
- Impacto: Una firma reutilizable permitiría alterar From.
- CWE / control: CWE-347 / RFC 6376 §5.4; RFC 8301
- Recomendación: Exigir from en h=, comprobar x= y claves >=1024 bits.

### POSTRY-028 — Sin expiración, scopes, rotación ni revocación desde CLI/API
**LOW · CONFIRMED · P2 · no bloquea** — API keys

- Archivos: `src/index.js:212-237`, `bin/postry.js`
- Descripción: Cada clave tiene acceso total al proyecto y solo se revoca por código.
- Evidencia: Revisión de código.
- Impacto: Una clave filtrada vale indefinidamente.
- CWE / control: CWE-613 / ASVS V6/V7
- Recomendación: expires_at, scopes mínimos y comandos de gestión.

### POSTRY-032 — El re-claim por lease vencido ignora maxAttempts
**LOW · SUSPECTED · P2 · no bloquea** — Cola

- Archivos: `src/index.js:414-424`, `src/postgres-queue.js:55-66`, `src/postgres-store.js:534`
- Descripción: Un job que tumba o bloquea al worker se reclama sin fin; en PostgreSQL createMimeMessage (firma DKIM) queda fuera del try.
- Evidencia: Revisión de código.
- Impacto: Mensaje envenenado que bloquea la cabeza de la cola.
- CWE / control: CWE-835 / ISO 5055 Reliability
- Recomendación: Comprobar intentos al reclamar y capturar errores de construcción.

### POSTRY-033 — Migraciones sin control real de versión
**LOW · CONFIRMED · P2 · no bloquea** — Migraciones

- Archivos: `src/index.js:114-139`, `src/postgres-store.js:62-126`, `src/postgres-queue.js:19-37`
- Descripción: schema_migrations se rellena sin condicionar nada; PostgreSQL no tiene tabla de versiones y define postry_jobs dos veces (sin FK en PostgresQueue).
- Evidencia: Revisión de código.
- Impacto: Actualizaciones futuras frágiles.
- CWE / control: CWE-1059 / Requisito de migración
- Recomendación: Migraciones numeradas y transaccionales.

### POSTRY-034 — restore no verifica checksum ni ficheros -wal residuales
**LOW · SUSPECTED · P2 · no bloquea** — Backup/restore

- Archivos: `src/index.js:144-160`
- Descripción: Un -wal antiguo en el destino podría aplicarse sobre la copia restaurada.
- Evidencia: Revisión de código (no reproducido).
- Impacto: Posible corrupción tras restaurar.
- CWE / control: CWE-354 / ISO 27001 A.8.13
- Recomendación: Rechazar destinos con -wal/-shm, aceptar sha256 esperado y ejecutar foreign_key_check.

### POSTRY-039 — Nodemailer en runtime contra AGENTS.md
**LOW · CONFIRMED · P2 · no bloquea** — Dependencias

- Archivos: `package.json`
- Descripción: smtp-server y mailparser lo importan; AGENTS.md lo limita a desarrollo. mailparser 3.15.14 y smtp-server 3.23.4 disponibles.
- Evidencia: npm ls; npm outdated.
- Impacto: Contradicción documental.
- CWE / control: - / SSDF PW.4
- Recomendación: Actualizar la regla o sustituir dependencias; evaluar las versiones de parche.

### POSTRY-040 — Entradas malformadas devuelven 500; se lee el cuerpo antes de autenticar
**LOW · CONFIRMED · P2 · no bloquea** — API HTTP

- Archivos: `src/index.js:835`, `src/index.js:885`, `src/index.js:918-921`
- Descripción: %zz o JSON null producen 500; hasta 1 MiB se bufferiza sin API key.
- Evidencia: audit/tests/engine.audit.mjs "POSTRY-040"; resto por revisión.
- Impacto: Ruido y consumo de memoria.
- CWE / control: CWE-755 / ASVS V16
- Recomendación: Autenticar primero y mapear URIError/TypeError a 400.

### POSTRY-041 — Documentos desactualizados
**LOW · CONFIRMED · P2 · no bloquea** — Documentación

- Archivos: `docs/COMPARATIVE_ANALYSIS.md`, `docs/COMPLIANCE_MATRIX.md`, `docs/THREAT_MODEL.md`, `docs/EVIDENCE_INDEX.md`
- Descripción: Dicen que no hay drafts, backups o SBOM, ya implementados.
- Evidencia: Lectura cruzada.
- Impacto: Evidencia poco fiable.
- CWE / control: CWE-1059 / ISO 27001 7.5
- Recomendación: Actualizar con SHA y fecha.

### POSTRY-042 — Sin separación por capas; lógica duplicada entre backends; sin tipos
**LOW · CONFIRMED · P2 · no bloquea** — Arquitectura / mantenibilidad

- Archivos: `src/index.js`, `src/postgres-store.js`
- Descripción: No hay dominio/aplicación/puertos; persistencia, HTTP, SMTP y reglas conviven en dos clases. Complejidad hasta 94, 6,21 % duplicado, sin .d.ts ni TypeScript (97 errores checkJs).
- Evidencia: evidence/334964d/eslint.json, tsc.log.
- Impacto: Divergencia de comportamiento (origen de 004, 015, 016, 021).
- CWE / control: CWE-1047, CWE-1121 / ISO 5055 Maintainability
- Recomendación: Extraer núcleo de estados/validación compartido y un router HTTP único; publicar tipos.

### POSTRY-044 — Firma sin timestamp; solo loopback y un destino
**LOW · CONFIRMED · P2 · no bloquea** — Webhooks

- Archivos: `src/index.js:675-712`
- Descripción: Sin ventana anti-replay; no existen en PostgreSQL.
- Evidencia: Revisión de código.
- Impacto: Replay por un intermediario local.
- CWE / control: CWE-294 / ASVS V4
- Recomendación: Firmar timestamp.body y documentar verificación.

### POSTRY-045 — Las pruebas omiten casos y se saltan en silencio
**LOW · CONFIRMED · P2 · no bloquea** — Pruebas

- Archivos: `test/`
- Descripción: npm test sale en verde sin PostgreSQL ni OpenSSL (skips). No hay casos negativos de DMARC/SPF, ni concurrencia o crash; la suite existente no detecta 001-003.
- Evidencia: Cobertura de ramas 62 % con PostgreSQL (STARTTLS omitido).
- Impacto: Regresiones no detectadas.
- CWE / control: - / SSDF PW.8
- Recomendación: Fallar en CI si hay skips; incorporar las pruebas de audit/tests tras corregir.

### POSTRY-043 — Funciones pedidas no implementadas
**INFO · CONFIRMED · P3 · no bloquea** — Alcance funcional

- Archivos: `src/provider-adapters.js`
- Descripción: Gmail API, Microsoft Graph, IMAP, OAuth (renovación/revocación), sincronización, adjuntos en la API, ARC, envío autenticado entrante (submission), lista de supresión, anti-spam/phishing y Redis no existen. provider-adapters solo comprueba nombres de métodos. S3 no está integrado en el motor.
- Evidencia: Lectura de código.
- Impacto: No se deben anunciar.
- CWE / control: - / PRD
- Recomendación: Documentar como no soportado.

### Descartados (FALSE_POSITIVE)
- SMTP smuggling por secuencias con LF/CR sueltos: probado, no entrega un segundo mensaje.
- Inyección de cabeceras por Subject con CR/LF: rechazada.
- Lectura de mensajes entre tenants por ID: rechazada (404) en las pruebas existentes y de control.
- Inyección SQL: consultas parametrizadas; el único SQL interpolado (VACUUM INTO) escapa comillas y la ruta la da el integrador.
- XSS en el dashboard: usa textContent y CSP restrictiva.
- Open relay: RCPT limitado a direcciones registradas (salvo lo indicado en 005).
