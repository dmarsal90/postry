# Plan de remediación V2

Base: árbol de trabajo con manifiesto `da7776e67456`. **Primero haz commit del estado actual en la rama** (decisión del propietario): sin commit no hay CI ni trazabilidad.

Reglas: ver fallar la prueba antes de corregir; no modificar aserciones de `audit/`; para DKIM, verificar contra una implementación ajena; PostgreSQL y SQLite juntos.

Ejecutar: copiar el árbol, extraer la base (`git archive --prefix=base/ 334964d src`) y lanzar `node --test --test-concurrency=1 audit/v2/tests/*.audit.mjs` con un PostgreSQL desechable (las pruebas vacían tablas `postry_tenants`).


## Lote 1 — roto para cualquier usuario

### V2-016 [HIGH] La firma y verificación DKIM no son interoperables
- Archivos: `src/dkim.js:26`, `src/dkim.js:64`, `src/dkim.js:78`
- Cambio: Canonicalizar DKIM-Signature sin CRLF final en firmante y verificador.
- Aceptación: Prueba V2-016 y verificación cruzada con una implementación independiente.

### POSTRY-013 [MEDIUM] DKIM falla con oversigning y con canonicalización distinta de relaxed/relaxed (PARTIAL)
- Falta: Oversigning corregido. c=simple se acepta pero se canonicaliza como relaxed; h= con espacios se rechaza.
- Aceptación: La prueba POSTRY-013 y vectores simple pasan.
- Evidencia: audit/v2/tests "V2-005" (2 casos) fallan también con el CRLF corregido (evidence/dkim-after-crlf-fix.log)

### V2-002 [HIGH] Un solo mensaje entrante congela el motor (ReDoS)
- Archivos: `src/dkim.js:21`
- Cambio: Recortar con un bucle lineal o (?<![ \t])[ \t]+$, y limitar longitud de línea.
- Aceptación: 1 MiB hostil verificado en < 1 s.

### V2-018 [HIGH] El modo local por CLI, API y ejemplo ya no puede usarse
- Archivos: `bin/postry.js:38`, `examples/local-mailbox.mjs`, `src/index.js:282`
- Cambio: Exención explícita y acotada en modo local (dominios .test/.localhost, listeners loopback, sin entrega externa), nunca activa con transporte SMTP real.
- Aceptación: init → buzón → envío → lectura funciona desde el tarball sin DNS; con entrega externa sigue exigiendo verificación.

### V2-008 [MEDIUM] Un asunto aceptado por la API nunca se entrega
- Archivos: `src/mime.js:29`, `src/postgres-store.js:691`
- Cambio: Codificar o plegar palabras largas, o rechazar en la API; capturar el error en PostgreSQL.
- Aceptación: Pruebas V2-008 en ambos backends.

### POSTRY-032 [LOW] El re-claim por lease vencido ignora maxAttempts (NOT_FIXED)
- Falta: Pasa de SUSPECTED a CONFIRMED. Con V2-008 genera un bucle permanente.
- Aceptación: Prueba de job que siempre lanza.
- Evidencia: audit/v2/tests "V2-008 PostgreSQL": 5 reclamaciones con maxAttempts=2


## Lote 2 — aislamiento y disponibilidad

### V2-001 [HIGH] Cualquier tenant puede secuestrar un dominio sin demostrar propiedad
- Archivos: `src/index.js:264`, `src/postgres-store.js:186`
- Cambio: Unicidad solo para registros verificados; pendientes por (tenant, proyecto, dominio) con caducidad.
- Aceptación: El propietario real registra y verifica aunque existan reservas ajenas; SQLite y PostgreSQL.

### POSTRY-008 [HIGH] El proceso muere al caerse una conexión inactiva de PostgreSQL (PARTIAL)
- Falta: Solo cubre conexiones inactivas; una conexión en uso que se corta sigue tumbando el proceso. Severidad HIGH.
- Aceptación: La prueba POSTRY-008 pasa y la siguiente consulta funciona.
- Evidencia: audit/v2/tests "V2-017": Unhandled error event, exit 1

### POSTRY-003 [HIGH] DMARC p=reject se esquiva con dos direcciones en From (PARTIAL)
- Falta: La lista y la cabecera duplicada ya se rechazan; un From sin dirección (grupo, <>, palabra suelta) sigue saltándose DMARC. Severidad HIGH.
- Aceptación: Los tres casos (lista, cabecera duplicada, sin From) se rechazan con DMARC activo.
- Evidencia: audit/v2/tests "V2-004" (4 casos): 250 con p=reject

### POSTRY-023 [MEDIUM] Sin límites de abuso en recepción (PARTIAL)
- Falta: Solo se añadió tope de 100 RCPT. Sin límite por IP, tasa ni cuota.
- Aceptación: La prueba POSTRY-023 y pruebas de límite por IP pasan.
- Evidencia: audit/v2/tests "POSTRY-023": 421 al remitente legítimo; 300/300 aceptados

### V2-007 [MEDIUM] Sin plazo absoluto de sesión SMTP
- Archivos: `src/smtp-transport.js:90`
- Cambio: Plazo absoluto por comando y por sesión.
- Aceptación: Prueba V2-007.

### POSTRY-019 [MEDIUM] Entrega directa sin filtro de destinos internos (NOT_FIXED)
- Falta: SSRF SMTP intacto.
- Aceptación: Prueba: MX a 10.0.0.1 y 127.0.0.1 se rechaza sin opt-in.
- Evidencia: audit/v2/tests "POSTRY-019": entrega a 127.0.0.1; intenta conectar a 10/8 y 169.254

### V2-020 [LOW] Un tenant puede averiguar si una dirección existe
- Archivos: `src/index.js:348`, `src/postgres-store.js:260`
- Cambio: Comprobar el dominio antes del registro.
- Aceptación: Dirección ajena existente o no devuelve 403.


## Lote 3 — no perder ni duplicar correo

### POSTRY-029 [MEDIUM] Sin estado de entrega incierta; resultados por destinatario no atómicos (NOT_FIXED)
- Falta: Ningún test de los 37 lo cubría.
- Aceptación: Pruebas con corte tras DATA y kill del proceso a mitad de bucle.
- Evidencia: audit/v2/tests "POSTRY-029" (2 casos): 4 copias; aceptado sin persistir

### POSTRY-046 [HIGH] Errores temporales se convierten en rebote definitivo en segundos (PARTIAL)
- Falta: Backoff añadido; no alcanza 72 h. La prueba anterior no medía la ventana.
- Aceptación: Con 451 continuado el job sigue en cola horas/días y los intervalos crecen.
- Evidencia: audit/v2/tests "POSTRY-046": 51,5 h (jitter mínimo) y 63,5 h (mediano), 20 intentos

### POSTRY-007 [MEDIUM] Una entrega más lenta que su lease se envía dos veces (PARTIAL)
- Falta: Heartbeat solo en SQLite.
- Aceptación: La prueba POSTRY-007 pasa.
- Evidencia: audit/v2/tests "POSTRY-007 PostgreSQL": 2 copias

### POSTRY-021 [MEDIUM] Rebotes asíncronos ignorados o falsificables (PARTIAL)
- Falta: Content-Type plegado corregido; falsificación reproducida (antes SUSPECTED); PostgreSQL sigue sin DSN.
- Aceptación: DSN plegado actualiza estado en ambos backends.
- Evidencia: audit/v2/tests "V2-013": un DSN externo falsificado marca bounced

### V2-011 [MEDIUM] Un rechazo de configuración del relay rebota el correo definitivamente
- Archivos: `src/smtp-transport.js:8`
- Cambio: Tratar errores de saludo/AUTH/MAIL del relay como temporales o pausar el transporte.
- Aceptación: Prueba V2-011.

### POSTRY-016 [MEDIUM] Rechazo permanente 5xx se reintenta y acaba como failed (PARTIAL)
- Falta: 550 total ya rebota; al agotar reintentos PostgreSQL deja failed y destinatarios queued en vez de partial_bounce/bounced.
- Aceptación: La prueba POSTRY-016 pasa y hay paridad entre backends.
- Evidencia: inspección de src/postgres-store.js (failMessage)

### V2-014 [MEDIUM] Una base afectada por POSTRY-004 ya no arranca
- Archivos: `src/index.js:163`
- Cambio: Informar las direcciones en conflicto y ofrecer un procedimiento o comando de resolución.
- Aceptación: Prueba V2-014 o procedimiento probado.


## Lote 4 — paridad y contrato

### POSTRY-022 [MEDIUM] Amplificación de memoria al renderizar plantillas (PARTIAL)
- Falta: Acotado en SQLite; PostgreSQL sin límite y lee miembros heredados ({{constructor}}).
- Aceptación: La prueba POSTRY-022 pasa (413).
- Evidencia: audit/v2/tests "POSTRY-022 PostgreSQL" falla

### POSTRY-024 [MEDIUM] Un job por cada intervalo de sondeo (PARTIAL)
- Falta: SQLite drena en lotes; PostgreSQL sin cambios.
- Aceptación: La prueba POSTRY-024 pasa.
- Evidencia: inspección de startWorker en src/postgres-store.js

### V2-015 [LOW] sendDraft en PostgreSQL rechaza una idempotency key que SQLite reutiliza
- Archivos: `src/postgres-store.js:433`
- Cambio: Misma lógica que send().
- Aceptación: Prueba V2-015.

### V2-010 [MEDIUM] Direcciones UTF-8 enviadas sin SMTPUTF8
- Archivos: `src/mime.js:9`
- Cambio: Rechazar en la API o negociar SMTPUTF8.
- Aceptación: Prueba V2-010.

### POSTRY-020 [MEDIUM] Cabeceras salientes no conformes (PARTIAL)
- Falta: Plegado correcto, con dos regresiones: asunto válido que nunca se entrega y direcciones UTF-8 sin SMTPUTF8.
- Aceptación: Las dos pruebas pasan.
- Evidencia: audit/v2/tests V2-008 y V2-010 fallan; fuzz V2-009 de 600 asuntos pasa

### POSTRY-031 [MEDIUM] OpenAPI y API real divergen (PARTIAL)
- Falta: Event.data añadido; siguen status enum [queued] heredado, Template name 200 vs 100 y diferencias SQLite/PostgreSQL.
- Aceptación: Validación de respuestas contra el esquema en CI.
- Evidencia: docs/openapi.yaml; V2-015

### V2-019 [LOW] Cualquier TypeError interno se devuelve como 400 con su mensaje
- Archivos: `src/index.js:995`
- Cambio: Mapear solo errores de validación propios.
- Aceptación: Un TypeError inducido devuelve 500 genérico.

### POSTRY-002 [MEDIUM] Alineación DMARC entre dominios no relacionados bajo sufijos públicos (PARTIAL)
- Falta: co.uk corregido; tldts se usa con allowPrivateDomains:false. Severidad residual MEDIUM.
- Aceptación: attacker.co.uk no alinea con victim.co.uk sin configuración adicional.
- Evidencia: audit/v2/tests "POSTRY-002 ... private public suffix" falla: attacker.duckdns.org alinea con victim.duckdns.org

### POSTRY-011 [MEDIUM] Resultados SPF no conformes (PARTIAL)
- Falta: neutral e IPv4 mapeada corregidos; redirect= aún se evalúa antes que los mecanismos.
- Aceptación: Pruebas POSTRY-011 más caso redirect.
- Evidencia: audit/v2/tests "V2-006": fail en vez de pass

### POSTRY-012 [LOW] Se acepta una firma que no cubre From (PARTIAL)
- Falta: Exige From; no comprueba x= ni longitud de clave.
- Aceptación: La prueba POSTRY-012 pasa.
- Evidencia: inspección de src/dkim.js

### POSTRY-040 [LOW] Entradas malformadas devuelven 500; se lee el cuerpo antes de autenticar (PARTIAL)
- Falta: Sin 500; el cuerpo se sigue leyendo antes de autenticar y ver V2-019.
- Aceptación: La prueba POSTRY-040 pasa.
- Evidencia: audit/tests POSTRY-040 y fuzz pasan


## Lote 5 — gates y resto

### POSTRY-037 [MEDIUM] El commit auditado no tiene SAST en CI (PENDING_EXTERNAL)
- Falta: Workflow definido; nunca ejecutado sobre este contenido.
- Aceptación: Run de CI con CodeQL y Semgrep en verde sobre el SHA del release.
- Evidencia: .github/workflows/ci.yml; árbol sin commit

### POSTRY-038 [HIGH] No hay licencia de distribución aprobada (PENDING_EXTERNAL)
- Falta: private y UNLICENSED, sin LICENSE.
- Aceptación: LICENSE aprobada en el tarball.
- Evidencia: package.json

### POSTRY-045 [LOW] Las pruebas omiten casos y se saltan en silencio (PARTIAL)
- Falta: DKIM solo se prueba dentro del test STARTTLS, contra sí mismo.
- Aceptación: CI sin skips y con las pruebas de regresión.
- Evidencia: suite: 1 skip sin openssl; cobertura de dkim.js 11 % sin esa prueba

### POSTRY-027 [MEDIUM] Cuerpos y MIME sin cifrar; permisos solo por directorio (NOT_FIXED)
- Falta: Base legible por otros usuarios si el directorio lo permite; sin cifrado.
- Aceptación: Permisos 0600 verificados por prueba.
- Evidencia: audit/v2/tests "POSTRY-027" falla; tarball-smoke.log: -rw-r--r--

### POSTRY-028 [LOW] Sin expiración, scopes, rotación ni revocación desde CLI/API (NOT_FIXED)
- Falta: Sin expiración, scopes ni rotación. La revocación funciona.
- Aceptación: Pruebas de expiración y scope.
- Evidencia: audit/v2/tests "V2-012": clave con expiresAt pasado sigue válida

### POSTRY-026 [MEDIUM] Sin borrado, retención ni paginación (NOT_FIXED)
- Falta: Sin borrado, retención ni paginación.
- Aceptación: Pruebas de borrado en cascada y de paginación.
- Evidencia: inspección

### POSTRY-033 [LOW] Migraciones sin control real de versión (NOT_FIXED)
- Falta: v7 y v8 son marcas vacías; PostgreSQL sin tabla de versiones.
- Aceptación: Prueba de actualización desde cada versión.
- Evidencia: inspección

### POSTRY-034 [LOW] restore no verifica checksum ni ficheros -wal residuales (NOT_FIXED)
- Falta: Rechazar destinos con -wal/-shm, aceptar sha256 esperado y ejecutar foreign_key_check.
- Aceptación: Prueba con -wal residual.
- Evidencia: inspección (no reproducido)

### V2-021 [LOW] La propiedad de dominio no caduca ni se revalida
- Archivos: `src/index.js:282`
- Cambio: Revalidación periódica y revocación.
- Aceptación: Sin TXT durante el periodo, se suspende el envío.

### POSTRY-039 [LOW] Nodemailer en runtime contra AGENTS.md (NOT_FIXED)
- Falta: No es un falso positivo: la regla sigue diciendo "solo desarrollo". La autorización del propietario que cita Codex no la he podido verificar.
- Aceptación: AGENTS.md coherente.
- Evidencia: AGENTS.md:4; npm ls

### POSTRY-041 [LOW] Documentos desactualizados (NOT_VERIFIED)
- Falta: Actualizar con SHA y fecha.
- Aceptación: Revisión sin contradicciones.
- Evidencia: no se releyeron todos los documentos

### POSTRY-044 [LOW] Firma sin timestamp; solo loopback y un destino (NOT_FIXED)
- Falta: Firma de webhook sin timestamp.
- Aceptación: Prueba de rechazo de firma antigua.
- Evidencia: inspección

### POSTRY-042 [LOW] Sin separación por capas; lógica duplicada entre backends; sin tipos (NOT_FIXED)
- Falta: La duplicación causa las brechas 007, 022, 024.
- Aceptación: Paridad probada con una misma suite en ambos backends.
- Evidencia: ESLint / tamaño: index.js 1323, postgres-store.js 947 líneas

### POSTRY-030 [MEDIUM] El inicio rápido del README falla y el ejemplo no muestra mensajes (PARTIAL)
- Falta: El README funciona (con resolver inyectado); la CLI y examples/local-mailbox.mjs no pueden completar el flujo local.
- Aceptación: El README se ejecuta en CI desde el tarball.
- Evidencia: evidence/tarball-smoke.log

### POSTRY-005 [HIGH] Sin verificación de dominio ni de remitente autorizado (FIXED_WITH_REGRESSION)
- Falta: La autorización por dominio funciona, pero introduce secuestro de dominios (V2-001) e inutiliza el modo local (V2-018).
- Aceptación: Enviar o registrar direcciones de un dominio no verificado por el proyecto devuelve 403.
- Evidencia: audit/v2/tests controles de dominio ajeno pasan; V2-001 y V2-018 fallan

### POSTRY-043 [INFO] Funciones pedidas no implementadas (NOT_FIXED)
- Falta: Alcance no implementado (informativo).
- Aceptación: README con matriz de capacidades.
- Evidencia: inspección
