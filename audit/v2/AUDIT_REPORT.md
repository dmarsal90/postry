# Informe de la segunda auditoría — Postry 0.1.0

## 1. Estado auditado
- Rama `fix/independent-security-audit`, HEAD `334964d54c127eae773303a9f1f87dc9466a26f5` (sin commits nuevos).
- 119 archivos (modificados, nuevos y sin cambios; `.env` y `audit/v2/` excluidos). Huellas en `evidence/manifest.sha256` (SHA-256 `da7776e67456652789d8fbdb200f2cc48a476577219baae086921534552506ce`), diff en `evidence/worktree.diff` (`d71324f25febe39f5dd4a367d5685b15b33ab5a6fb330834233639e029b4d07f`), estado en `evidence/git-status.txt`. El diff no incluye el contenido de los archivos nuevos; sus huellas están en el manifiesto.
- Se trabajó sobre una copia; al terminar el árbol coincidía con el manifiesto (sin cambios concurrentes). Había procesos `codex` abiertos en la máquina.
- Herramientas: Node 22.13.0 / 22.22.2 / 22.24.0 / 24 / 26, PostgreSQL 17.12, Semgrep 1.189.0, Gitleaks 8.30.1, ESLint 10.17.0, TypeScript 5, mailauth 8.2.4 y nodemailer 11.2.0 como referencias DKIM.

## 2. Integridad de las pruebas
Los informes de Codex dicen que `audit/` se preservó sin modificación, y a la vez que se adaptaron pruebas. Lo cierto: **tres archivos de `audit/tests/` cambiaron** respecto a mi copia original (`evidence/audit-tests-changes.diff`).

| Cambio | Valoración |
|---|---|
| `helpers.mjs`, `postgres.audit.mjs`: verifican dominios sintéticos antes de cada prueba | Necesario por el nuevo requisito. No reduce aserciones, pero nadie prueba ya el comportamiento sin verificar salvo 005 |
| `engine.audit.mjs` 025: la consulta única se sustituye por dos | Legítimo: el código real se dividió igual |
| `domain-auth.audit.mjs` | Sin cambios |

No encontré aserciones debilitadas. El problema es la cobertura: varias pruebas originales (mías) eran insuficientes y la remediación se ajustó a ellas. Mutaciones sobre copias: M1 (quitar registro de direcciones) detectada; M2 (2 intentos) y M3 (cualquier dominio verificado) **no detectadas**.

## 3. Hallazgos anteriores (46)

| ID | Sev. original | Codex | 2ª auditoría | Bloquea | Nota y evidencia |
|---|---|---|---|---|---|
| 001 | HIGH | FIXED_VERIFIED | **FIXED** |  | CIDR ip4/ip6 aplicado. · _audit/tests POSTRY-001 pasa_ |
| 002 | HIGH | FIXED_VERIFIED | **PARTIAL** |  | co.uk corregido; tldts se usa con allowPrivateDomains:false. Severidad residual MEDIUM. · _audit/v2/tests "POSTRY-002 ... private public suffix" falla: attacker.duckdns.org alinea con victim.duckdns.org_ |
| 003 | HIGH | FIXED_VERIFIED | **PARTIAL** | sí | La lista y la cabecera duplicada ya se rechazan; un From sin dirección (grupo, <>, palabra suelta) sigue saltándose DMARC. Severidad HIGH. · _audit/v2/tests "V2-004" (4 casos): 250 con p=reject_ |
| 004 | HIGH | FIXED_VERIFIED | **FIXED** |  | Registro único de direcciones. Residual: V2-014 (actualización) y V2-020. · _audit/tests POSTRY-004 pasa; mutación M1 detectada_ |
| 005 | HIGH | FIXED_VERIFIED | **FIXED_WITH_REGRESSION** | sí | La autorización por dominio funciona, pero introduce secuestro de dominios (V2-001) e inutiliza el modo local (V2-018). · _audit/v2/tests controles de dominio ajeno pasan; V2-001 y V2-018 fallan_ |
| 006 | MEDIUM | FIXED_VERIFIED | **FIXED** |  | close() drena antes de marcar cerrado. · _audit/tests POSTRY-006 pasa_ |
| 007 | MEDIUM | FIXED_VERIFIED | **PARTIAL** | sí | Heartbeat solo en SQLite. · _audit/v2/tests "POSTRY-007 PostgreSQL": 2 copias_ |
| 008 | HIGH | FIXED_VERIFIED | **PARTIAL** | sí | Solo cubre conexiones inactivas; una conexión en uso que se corta sigue tumbando el proceso. Severidad HIGH. · _audit/v2/tests "V2-017": Unhandled error event, exit 1_ |
| 009 | MEDIUM | FIXED_VERIFIED | **FIXED** |  |  _audit/tests POSTRY-009 pasa; fuzz HTTP SQLite sin 500_ |
| 010 | MEDIUM | FIXED_VERIFIED | **FIXED** |  | pct= sigue sin aplicarse. · _audit/tests POSTRY-010 pasa_ |
| 011 | MEDIUM | FIXED_PENDING_VALIDATION | **PARTIAL** |  | neutral e IPv4 mapeada corregidos; redirect= aún se evalúa antes que los mecanismos. · _audit/v2/tests "V2-006": fail en vez de pass_ |
| 012 | LOW | FIXED_PENDING_VALIDATION | **PARTIAL** |  | Exige From; no comprueba x= ni longitud de clave. · _inspección de src/dkim.js_ |
| 013 | MEDIUM | FIXED_PENDING_VALIDATION | **PARTIAL** | sí | Oversigning corregido. c=simple se acepta pero se canonicaliza como relaxed; h= con espacios se rechaza. · _audit/v2/tests "V2-005" (2 casos) fallan también con el CRLF corregido (evidence/dkim-after-crlf-fix.log)_ |
| 014 | MEDIUM | FIXED_VERIFIED | **FIXED** |  |  _audit/tests POSTRY-014 pasa_ |
| 015 | MEDIUM | FIXED_VERIFIED | **FIXED** |  |  _audit/tests POSTRY-015 pasa_ |
| 016 | MEDIUM | FIXED_VERIFIED | **PARTIAL** |  | 550 total ya rebota; al agotar reintentos PostgreSQL deja failed y destinatarios queued en vez de partial_bounce/bounced. · _inspección de src/postgres-store.js (failMessage)_ |
| 017 | MEDIUM | FIXED_VERIFIED | **FIXED** |  | Paridad de idempotencia: V2-015. · _audit/tests POSTRY-017 pasa_ |
| 018 | MEDIUM | FIXED_VERIFIED | **FIXED** |  | Falta plazo absoluto: V2-007. · _audit/tests POSTRY-018 pasa_ |
| 019 | MEDIUM | NOT_FIXED | **NOT_FIXED** |  | SSRF SMTP intacto. · _audit/v2/tests "POSTRY-019": entrega a 127.0.0.1; intenta conectar a 10/8 y 169.254_ |
| 020 | MEDIUM | FIXED_VERIFIED | **PARTIAL** | sí | Plegado correcto, con dos regresiones: asunto válido que nunca se entrega y direcciones UTF-8 sin SMTPUTF8. · _audit/v2/tests V2-008 y V2-010 fallan; fuzz V2-009 de 600 asuntos pasa_ |
| 021 | MEDIUM | FIXED_PENDING_VALIDATION | **PARTIAL** |  | Content-Type plegado corregido; falsificación reproducida (antes SUSPECTED); PostgreSQL sigue sin DSN. · _audit/v2/tests "V2-013": un DSN externo falsificado marca bounced_ |
| 022 | MEDIUM | FIXED_PENDING_VALIDATION | **PARTIAL** |  | Acotado en SQLite; PostgreSQL sin límite y lee miembros heredados ({{constructor}}). · _audit/v2/tests "POSTRY-022 PostgreSQL" falla_ |
| 023 | MEDIUM | FIXED_PENDING_VALIDATION | **PARTIAL** | sí | Solo se añadió tope de 100 RCPT. Sin límite por IP, tasa ni cuota. · _audit/v2/tests "POSTRY-023": 421 al remitente legítimo; 300/300 aceptados_ |
| 024 | MEDIUM | FIXED_VERIFIED | **PARTIAL** |  | SQLite drena en lotes; PostgreSQL sin cambios. · _inspección de startWorker en src/postgres-store.js_ |
| 025 | MEDIUM | FIXED_VERIFIED | **FIXED** |  |  _audit/tests POSTRY-025 (adaptada) pasa; la consulta real sí se dividió_ |
| 026 | MEDIUM | NOT_FIXED | **NOT_FIXED** |  | Sin borrado, retención ni paginación. · _inspección_ |
| 027 | MEDIUM | NOT_FIXED | **NOT_FIXED** |  | Base legible por otros usuarios si el directorio lo permite; sin cifrado. · _audit/v2/tests "POSTRY-027" falla; tarball-smoke.log: -rw-r--r--_ |
| 028 | LOW | NOT_FIXED | **NOT_FIXED** |  | Sin expiración, scopes ni rotación. La revocación funciona. · _audit/v2/tests "V2-012": clave con expiresAt pasado sigue válida_ |
| 029 | MEDIUM | NOT_FIXED | **NOT_FIXED** | sí | Ningún test de los 37 lo cubría. · _audit/v2/tests "POSTRY-029" (2 casos): 4 copias; aceptado sin persistir_ |
| 030 | MEDIUM | FIXED_VERIFIED | **PARTIAL** | sí | El README funciona (con resolver inyectado); la CLI y examples/local-mailbox.mjs no pueden completar el flujo local. · _evidence/tarball-smoke.log_ |
| 031 | MEDIUM | FIXED_PENDING_VALIDATION | **PARTIAL** |  | Event.data añadido; siguen status enum [queued] heredado, Template name 200 vs 100 y diferencias SQLite/PostgreSQL. · _docs/openapi.yaml; V2-015_ |
| 032 | LOW | NOT_FIXED | **NOT_FIXED** | sí | Pasa de SUSPECTED a CONFIRMED. Con V2-008 genera un bucle permanente. · _audit/v2/tests "V2-008 PostgreSQL": 5 reclamaciones con maxAttempts=2_ |
| 033 | LOW | NOT_FIXED | **NOT_FIXED** |  | v7 y v8 son marcas vacías; PostgreSQL sin tabla de versiones. · _inspección_ |
| 034 | LOW | NOT_FIXED | **NOT_FIXED** |  |  _inspección (no reproducido)_ |
| 035 | LOW | FIXED_VERIFIED | **FIXED** |  |  _git check-ignore .env_ |
| 036 | MEDIUM | FIXED_VERIFIED | **FIXED** |  | Incluye documentos internos y el borrador de licencia. · _evidence/tarball-files.txt: 53 archivos, sin tests ni audit/_ |
| 037 | MEDIUM | FIXED_PENDING_VALIDATION | **PENDING_EXTERNAL** | sí | Workflow definido; nunca ejecutado sobre este contenido. · _.github/workflows/ci.yml; árbol sin commit_ |
| 038 | HIGH | PENDING_EXTERNAL | **PENDING_EXTERNAL** | sí | private y UNLICENSED, sin LICENSE. · _package.json_ |
| 039 | LOW | FALSE_POSITIVE_WITH_EVIDENCE | **NOT_FIXED** |  | No es un falso positivo: la regla sigue diciendo "solo desarrollo". La autorización del propietario que cita Codex no la he podido verificar. · _AGENTS.md:4; npm ls_ |
| 040 | LOW | FIXED_PENDING_VALIDATION | **PARTIAL** |  | Sin 500; el cuerpo se sigue leyendo antes de autenticar y ver V2-019. · _audit/tests POSTRY-040 y fuzz pasan_ |
| 041 | LOW | NOT_FIXED | **NOT_VERIFIED** |  |  _no se releyeron todos los documentos_ |
| 042 | LOW | NOT_FIXED | **NOT_FIXED** |  | La duplicación causa las brechas 007, 022, 024. · _ESLint / tamaño: index.js 1323, postgres-store.js 947 líneas_ |
| 043 | INFO | NOT_FIXED | **NOT_FIXED** |  | Alcance no implementado (informativo). · _inspección_ |
| 044 | LOW | NOT_FIXED | **NOT_FIXED** |  | Firma de webhook sin timestamp. · _inspección_ |
| 045 | LOW | FIXED_PENDING_VALIDATION | **PARTIAL** |  | DKIM solo se prueba dentro del test STARTTLS, contra sí mismo. · _suite: 1 skip sin openssl; cobertura de dkim.js 11 % sin esa prueba_ |
| 046 | HIGH | FIXED_PENDING_VALIDATION | **PARTIAL** | sí | Backoff añadido; no alcanza 72 h. La prueba anterior no medía la ventana. · _audit/v2/tests "POSTRY-046": 51,5 h (jitter mínimo) y 63,5 h (mediano), 20 intentos_ |

## 4. Hallazgos nuevos

### V2-001 — Cualquier tenant puede secuestrar un dominio sin demostrar propiedad
**HIGH · CONFIRMED · bloquea** · introducido por la remediación

- Archivos: `src/index.js:264`, `src/postgres-store.js:186`
- Descripción: domain es clave primaria global y se reserva al registrar, antes de verificar. No caduca ni puede borrarse.
- Evidencia: tenancy.audit.mjs y postgres.audit.mjs: el propietario recibe 409 "domain is already registered".
- Impacto: Denegación permanente entre tenants: nadie más puede usar ese dominio.
- CWE / control: CWE-863, CWE-400 / ASVS V8 (aislamiento)
- Recomendación: Unicidad solo para registros verificados; pendientes por (tenant, proyecto, dominio) con caducidad.

### V2-002 — Un solo mensaje entrante congela el motor (ReDoS)
**HIGH · CONFIRMED · bloquea** · preexistente (no detectado en la 1ª auditoría)

- Archivos: `src/dkim.js:21`
- Descripción: replace(/[ \t]+$/g) por línea es cuadrático ante espacios seguidos de otro carácter. Se ejecuta de forma síncrona antes de consultar DNS y basta una cabecera DKIM-Signature.
- Evidencia: 100 kB: 7,4 s; mensaje de 150 kB por SMTP: bucle de eventos bloqueado 16 s. Por ser cuadrático, 1 MiB serían del orden de minutos (extrapolación).
- Impacto: Un remitente sin autenticar detiene API, SMTP y workers en un receptor con DMARC activo (obligatorio para escuchar en público).
- CWE / control: CWE-1333 / ASVS V2; disponibilidad
- Recomendación: Recortar con un bucle lineal o (?<![ \t])[ \t]+$, y limitar longitud de línea.

### V2-016 — La firma y verificación DKIM no son interoperables
**HIGH · CONFIRMED · bloquea** · preexistente (no detectado en la 1ª auditoría)

- Archivos: `src/dkim.js:26`, `src/dkim.js:64`, `src/dkim.js:78`
- Descripción: canonicalHeader añade CRLF también a la cabecera DKIM-Signature, contra RFC 6376 §3.7. Postry solo se verifica a sí mismo.
- Evidencia: evidence/dkim-interop.log: mailauth rechaza la firma de Postry y Postry rechaza la de nodemailer. Quitando ese CRLF las 4 combinaciones pasan (dkim-interop-rootcause.log).
- Impacto: Toda firma saliente falla en el receptor; el correo entrante legítimo falla DKIM y puede rechazarse por DMARC p=reject.
- CWE / control: CWE-347 / RFC 6376 §3.7
- Recomendación: Canonicalizar DKIM-Signature sin CRLF final en firmante y verificador.

### V2-018 — El modo local por CLI, API y ejemplo ya no puede usarse
**HIGH · CONFIRMED · bloquea** · regresión de la remediación

- Archivos: `bin/postry.js:38`, `examples/local-mailbox.mjs`, `src/index.js:282`
- Descripción: Toda dirección exige un TXT real. init propone local.test, que nunca resolverá; la CLI no ofrece otra vía.
- Evidencia: evidence/tarball-smoke.log: verify, mailbox y send rechazados en instalación limpia.
- Impacto: El caso de uso principal (captura local de desarrollo) queda roto. Solo funciona inyectando un resolver en código.
- CWE / control: CWE-1059 / Requisito funcional
- Recomendación: Exención explícita y acotada en modo local (dominios .test/.localhost, listeners loopback, sin entrega externa), nunca activa con transporte SMTP real.

### V2-007 — Sin plazo absoluto de sesión SMTP
**MEDIUM · CONFIRMED · no bloquea** · preexistente, agravado por el heartbeat

- Archivos: `src/smtp-transport.js:90`
- Descripción: Solo hay timeout de inactividad. Un peer que gotea líneas mantiene la sesión; el heartbeat nuevo renueva el lease indefinidamente.
- Evidencia: protocol V2-007: sesión abierta tras 4 s con timeoutMs 300.
- Impacto: Un MX hostil puede detener la cola secuencial de todos los tenants durante horas.
- CWE / control: CWE-400 / Disponibilidad
- Recomendación: Plazo absoluto por comando y por sesión.

### V2-008 — Un asunto aceptado por la API nunca se entrega
**MEDIUM · CONFIRMED · bloquea** · regresión de la remediación

- Archivos: `src/mime.js:29`, `src/postgres-store.js:691`
- Descripción: foldedHeader lanza si una palabra supera 998 octetos; validateMessage admite asuntos de 998. En PostgreSQL createMimeMessage queda fuera del try.
- Evidencia: protocol V2-008 (queued con error) y postgres V2-008 (reclamado sin fin).
- Impacto: Mensaje aceptado y perdido; en PostgreSQL, trabajo envenenado.
- CWE / control: CWE-755 / Integridad de la cola
- Recomendación: Codificar o plegar palabras largas, o rechazar en la API; capturar el error en PostgreSQL.

### V2-010 — Direcciones UTF-8 enviadas sin SMTPUTF8
**MEDIUM · CONFIRMED · no bloquea** · introducido por la remediación

- Archivos: `src/mime.js:9`
- Descripción: addressValue admite cualquier no-espacio y el cliente no negocia SMTPUTF8.
- Evidencia: protocol V2-010.
- Impacto: Rechazo o corrupción en el peer.
- CWE / control: CWE-838 / RFC 6531
- Recomendación: Rechazar en la API o negociar SMTPUTF8.

### V2-011 — Un rechazo de configuración del relay rebota el correo definitivamente
**MEDIUM · CONFIRMED · no bloquea** · preexistente

- Archivos: `src/smtp-transport.js:8`
- Descripción: Cualquier 5xx en MAIL (p. ej. 530/535) se trata como permanente.
- Evidencia: delivery V2-011: bounced al primer intento.
- Impacto: Una credencial mal puesta vacía la cola como rebotes. Es una decisión de diseño discutible: el mensaje queda registrado como bounced.
- CWE / control: CWE-703 / RFC 5321
- Recomendación: Tratar errores de saludo/AUTH/MAIL del relay como temporales o pausar el transporte.

### V2-014 — Una base afectada por POSTRY-004 ya no arranca
**MEDIUM · CONFIRMED · no bloquea** · introducido por la remediación

- Archivos: `src/index.js:163`
- Descripción: La migración 6 aborta ante duplicados sin decir cuáles ni ofrecer herramienta.
- Evidencia: upgrade.audit.mjs V2-014 (base creada con 334964d).
- Impacto: El servicio no inicia tras actualizar. Es fail-closed, pero sin salida documentada.
- CWE / control: CWE-754 / Migración
- Recomendación: Informar las direcciones en conflicto y ofrecer un procedimiento o comando de resolución.

### V2-015 — sendDraft en PostgreSQL rechaza una idempotency key que SQLite reutiliza
**LOW · CONFIRMED · no bloquea** · introducido por la remediación

- Archivos: `src/postgres-store.js:433`
- Descripción: Inserta sin consultar el mensaje existente.
- Evidencia: postgres V2-015: 409.
- Impacto: Divergencia entre backends.
- CWE / control: CWE-440 / Idempotencia
- Recomendación: Misma lógica que send().

### V2-019 — Cualquier TypeError interno se devuelve como 400 con su mensaje
**LOW · CONFIRMED · no bloquea** · introducido por la remediación

- Archivos: `src/index.js:995`
- Descripción: handle() mapea TypeError a 400 y expone error.message.
- Evidencia: Inspección.
- Impacto: Fallos internos ocultos como errores del cliente y posible fuga de detalles.
- CWE / control: CWE-209 / ASVS V16
- Recomendación: Mapear solo errores de validación propios.

### V2-020 — Un tenant puede averiguar si una dirección existe
**LOW · CONFIRMED · no bloquea** · introducido por la remediación

- Archivos: `src/index.js:348`, `src/postgres-store.js:260`
- Descripción: La dirección se inserta en el registro global antes de comprobar el dominio: 409 frente a 403.
- Evidencia: Inspección del orden.
- Impacto: Enumeración entre tenants.
- CWE / control: CWE-204 / ASVS V8
- Recomendación: Comprobar el dominio antes del registro.

### V2-021 — La propiedad de dominio no caduca ni se revalida
**LOW · CONFIRMED · no bloquea** · introducido por la remediación

- Archivos: `src/index.js:282`
- Descripción: Una vez verificado, se mantiene aunque el TXT desaparezca o el dominio cambie de dueño.
- Evidencia: Inspección.
- Impacto: Un antiguo propietario conserva el envío.
- CWE / control: CWE-672 / ASVS V8
- Recomendación: Revalidación periódica y revocación.

Hipótesis descartadas: ReDoS en el parser DSN (lineal con 128 kB); plegado MIME altera asuntos (600 casos aleatorios sin cambios); render de plantillas en SQLite lee prototipos (usa `Object.hasOwn`).

## 5. Bloqueantes funcionales
**A. Reintentos.** Reloj simulado sobre la cola real: 20 intentos, rebote definitivo a las 51,5 h con jitter mínimo y 63,5 h con el mediano (máximo teórico cerca de 76 h). El backoff parte de `retryDelayMs`: con un valor pequeño la ventana se acorta mucho. PostgreSQL usa `clock_timestamp()` (no simulable): por inspección usa el mismo calendario y `maxAttempts`, no configurable desde el transporte.

**B. Estado incierto.** Si la conexión cae tras DATA se reenvía: 4 copias en 4 intentos. En modo directo un destinatario aceptado no se persiste hasta terminar el bucle: un fallo del proceso lo reenvía. No se observó pérdida en este camino; el riesgo es duplicación. Hace falta estado `uncertain` persistido y política explícita.

**C. Límites.** Efectivos y persistentes: tope de cola (50 envíos → 5 aceptados, sobrevive al reinicio; 40 concurrentes en PostgreSQL → 5) y 100 RCPT. Inexistentes: tasa por origen, cuota de almacenamiento, límite de conexiones por IP, límites de dominios/buzones/plantillas. No hace falta Redis: basta contador en memoria para conexiones/tasa y una tabla SQLite para cuotas.

Siguen abiertos porque la remediación solo atendió lo que sus pruebas medían (ver resumen ejecutivo).

## 6. Fuzzing y resiliencia
Límites: contenedor con 1 GiB, 2 CPU, 512 procesos, sin red externa, 900 s por ejecución.

| Prueba | Resultado |
|---|---|
| 400 MIME malformados con DMARC | 250/550/554, listener vivo |
| 500 peticiones HTTP hostiles (API SQLite) | 200/400/404, ningún 500 |
| 600 asuntos aleatorios | sin alteraciones |
| SIGKILL durante escrituras SQLite | 2199 confirmados presentes, integrity_check ok |
| 3000 mensajes encolados y procesados | 3,8 s, 110 MB |
| 100 entrantes de 1 MB (20 en paralelo) | pico 231 MB |
| Corte de conexiones PostgreSQL en uso | **el proceso muere** |
| 20 conexiones SMTP ociosas | **remitente legítimo recibe 421** |

No ejecutado: fuzzing guiado por cobertura, carga prolongada, fugas a largo plazo, reinicio completo del servidor PostgreSQL, fuzzing de la API PostgreSQL.

## 7. Cadena de suministro
Producción: 29 → 31 paquetes de terceros (nuevos `tldts` y `tldts-core` 7.6.10, MIT). SBOM CycloneDX: 111 componentes (31 de producción, 80 de desarrollo). Sin scripts de instalación. `npm audit`: 0. `licenses:check` pasa (no revisé los textos uno a uno). `mailparser` y `smtp-server` tienen parches disponibles. **`pnpm-lock.yaml` sin seguimiento no contiene `tldts`:** está obsoleto; borrarlo o actualizarlo.

## 8. Instalación limpia
Tarball de 53 archivos (SHA-256 en `evidence/tarball.sha256`), instalado en proyecto vacío: 7 imports correctos, README ejecutable, `version`/`doctor`/`init` correctos, sin secretos ni bases. El flujo local por CLI falla (V2-018). Envío y recepción SMTP se verificaron con la suite (STARTTLS en host) y las pruebas nuevas, **no** desde el paquete instalado. Sin servicios externos obligatorios para SQLite.

## 9. Normativa (indicadores; sin certificación ni conformidad)

| Control | Implementación | Evidencia | Pendiente organizativo |
|---|---|---|---|
| ISO 27001 A.8.3 / ASVS V8 / CWE-863 | Parcial: propiedad de dominio; V2-001, V2-020 | Pruebas de aislamiento | Política de alta y disputa de dominios |
| ASVS V6-V7 (claves) | Revocación; sin expiración ni scopes | Control y V2-012 | Procedimiento de rotación |
| ASVS V2, V4 / CWE-400, 1333, 918 | Falla: V2-002, 007, 019, 023 | Pruebas dinámicas | Umbrales de abuso, respuesta a incidentes |
| ISO 27001 A.8.24 (cifrado) | No implementado (cuerpos, backups, rotación de claves) | 027 | Gestión de claves |
| A.8.10 / A.8.13 | Sin borrado; backup parcial | 026, 034 | Retención, RPO/RTO, simulacros |
| A.8.25, A.8.28 / SSDF PW.7, PW.8 | SAST definido en CI, no ejecutado | 037 | Revisión de código por humanos |
| SSDF PS.3, PW.4 | SBOM y avisos | evidence/ | Firma y procedencia del release |
| A.5.32 | Sin licencia | 038 | Aprobación legal |
| ISO 5055 Security / Reliability | Hallazgos abiertos (V2-002, V2-016, 007, 008) | Indicadores | - |
| ISO 5055 Performance / Maintainability | PostgreSQL rezagado; dos archivos de 947-1323 líneas, lógica duplicada | ESLint, inspección | - |

## 10. Límites de esta auditoría
Un único auditor IA, el mismo que hizo la primera; no hay segunda persona. Cobertura con PostgreSQL: 79,7 % líneas, 62,0 % ramas. Sin CodeQL. `docs/` no se releyó completo.
