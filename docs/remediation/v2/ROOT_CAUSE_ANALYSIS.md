# Análisis de causas raíz V2

Estado inicial, antes de cambios V2. Fuente: auditorías V1 y V2; árbol inspeccionado en `fix/independent-security-audit` con HEAD `334964d54c127eae773303a9f1f87dc9466a26f5` y manifiesto V2 `da7776e67456652789d8fbdb200f2cc48a476577219baae086921534552506ce`. La rama y el checkpoint V2 no se pudieron crear porque `.git/refs` está montado como solo lectura. No se tocó `audit/tests/`, `audit/v2/tests/` ni `audit/v2/evidence/`.

Las causas son hipótesis de código confirmadas por inspección y por las reproducciones citadas. Este documento no declara correcciones. Las pruebas V1 se ejecutaron con PostgreSQL aislado: 32 aprobadas y 5 fallidas de 37. Las cinco fallas comparten una colisión del fixture (`a.test` global entre tenants), que impide llegar al escenario que esas pruebas intentan comprobar; no se alteró el fixture. V2 se ejecutó con PostgreSQL aislado y el árbol base del commit auditado: 14 aprobadas y 37 fallidas de 51. La reproducción de 150 kB bloqueó el event loop aproximadamente 16,4 s. Esta es la línea base; las correcciones posteriores se registran en los entregables de resultados, sin sustituir los resultados previos.

## Causas raíz de hallazgos originales

### POSTRY-001 — SPF ignora el prefijo CIDR de ip4/ip6
- Severidad original: HIGH; reauditoría V2: FIXED.
- Causa raíz: La expresión separa el /24 en un grupo aparte y la rama ip4/ip6 solo mira el argumento, así que todo rango se compara como /32 (o /128).
- Superficie: src/domain-auth.js:69-80.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-001": 192.0.2.55 contra ip4:192.0.2.0/24 da fail.
- Estado previo y brecha: CIDR ip4/ip6 aplicado.

### POSTRY-002 — Alineación DMARC entre dominios no relacionados bajo sufijos públicos
- Severidad original: HIGH; reauditoría V2: PARTIAL.
- Causa raíz: El dominio organizacional se calcula como las dos últimas etiquetas: attacker.co.uk alinea con victim.co.uk. listenSmtp no exige organizationalDomain para escuchar en público.
- Superficie: src/domain-auth.js:125, src/domain-auth.js:139-145, src/index.js:973.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-002" (result=pass, spfAligned=true).
- Estado previo y brecha: co.uk corregido; tldts se usa con allowPrivateDomains:false. Severidad residual MEDIUM.

### POSTRY-003 — DMARC p=reject se esquiva con dos direcciones en From
- Severidad original: HIGH; reauditoría V2: PARTIAL.
- Causa raíz: Solo se evalúa parsed.from.value[0]. Con "From: a@atacante, ceo@victima" se evalúa el dominio del atacante. Si no hay dirección From, DMARC ni se ejecuta.
- Superficie: src/index.js:1035-1046.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "a second From address" (mensaje almacenado, dmarc=none).
- Estado previo y brecha: La lista y la cabecera duplicada ya se rechazan; un From sin dirección (grupo, <>, palabra suelta) sigue saltándose DMARC. Severidad HIGH.

### POSTRY-004 — Otro tenant puede romper la entrega a una dirección ajena
- Severidad original: HIGH; reauditoría V2: FIXED.
- Causa raíz: createMailbox solo comprueba mailboxes, no mailbox_aliases. En PostgreSQL además createAlias no comprueba mailboxes (dos índices únicos independientes). La dirección queda duplicada y RCPT exige exactamente una coincidencia.
- Superficie: src/index.js:239-261, src/postgres-store.js:170-199.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-004" (SQLite: 550 en el alias de la víctima); audit/tests/postgres.audit.mjs "POSTRY-004".
- Estado previo y brecha: Registro único de direcciones. Residual: V2-014 (actualización) y V2-020.

### POSTRY-005 — Sin verificación de dominio ni de remitente autorizado
- Severidad original: HIGH; reauditoría V2: FIXED_WITH_REGRESSION.
- Causa raíz: Cualquier API key puede enviar con cualquier From (firmado con la única clave DKIM del transporte, si existe) y registrar como mailbox cualquier dirección de cualquier dominio que nadie haya reclamado antes.
- Superficie: src/index.js:239-261, src/index.js:369-404, src/index.js:529, src/postgres-store.js:170-181.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-005"; inspección: no existe modelo de dominios.
- Estado previo y brecha: La autorización por dominio funciona, pero introduce secuestro de dominios (V2-001) e inutiliza el modo local (V2-018).

### POSTRY-008 — El proceso muere al caerse una conexión inactiva de PostgreSQL
- Severidad original: HIGH; reauditoría V2: PARTIAL.
- Causa raíz: No se registra pool.on("error"); node-postgres emite error en clientes inactivos y Node lo trata como excepción no capturada.
- Superficie: src/postgres-store.js:49, src/postgres-queue.js:14.
- Evidencia independiente: audit/tests/postgres.audit.mjs "POSTRY-008": pg_terminate_backend tumba el proceso.
- Estado previo y brecha: Solo cubre conexiones inactivas; una conexión en uso que se corta sigue tumbando el proceso. Severidad HIGH.

### POSTRY-038 — No hay licencia de distribución aprobada
- Severidad original: HIGH; reauditoría V2: PENDING_EXTERNAL.
- Causa raíz: private:true, UNLICENSED y sin LICENSE. El borrador prohíbe ejecutar y copiar, incompatible con distribuir un paquete instalable.
- Superficie: package.json, docs/LICENCIA_PROPIETARIA_BORRADOR.md.
- Evidencia independiente: package.json; el borrador; tarball-files.txt.
- Estado previo y brecha: private y UNLICENSED, sin LICENSE.

### POSTRY-046 — Errores temporales se convierten en rebote definitivo en segundos
- Severidad original: HIGH; reauditoría V2: PARTIAL.
- Causa raíz: Retardo fijo de 1 s y 5 intentos por defecto, sin backoff. Cualquier greylisting o caída breve agota los intentos.
- Superficie: src/index.js:573-579, src/index.js:600-601, src/postgres-store.js:46, src/postgres-store.js:555-562.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-046": bounced tras 6 s de respuestas 451.
- Estado previo y brecha: Backoff añadido; no alcanza 72 h. La prueba anterior no medía la ventana.

### POSTRY-009 — Una request-target malformada tumba la API sin autenticación
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: new URL() se ejecuta fuera de try dentro del handler async.
- Superficie: src/postgres-store.js:679.
- Evidencia independiente: audit/tests/postgres.audit.mjs "POSTRY-009": GET //[ provoca TypeError no capturado.

### POSTRY-036 — Sin lista blanca "files": npm pack incluye lo que haya en el árbol
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: En el árbol de trabajo (con cambios concurrentes ajenos) el pack llegó a 454 archivos, 393 de .phase6-sandbox con logs de npm. El commit limpio produce 58 archivos sin secretos pero incluye tests, AGENTS.md, CI y el borrador de licencia.
- Superficie: package.json, .npmignore.
- Evidencia independiente: evidence/334964d/pack-realtree.json y pack-dry.log.
- Estado previo y brecha: Incluye documentos internos y el borrador de licencia.

### POSTRY-037 — El commit auditado no tiene SAST en CI
- Severidad original: MEDIUM; reauditoría V2: PENDING_EXTERNAL.
- Causa raíz: El gate está definido pero no configurado ni ejecutado en 334964d. En esta auditoría se ejecutó Semgrep localmente (1 hallazgo); CodeQL no.
- Superficie: .github/workflows/ci.yml, docs/SAST_SETUP.md.
- Evidencia independiente: evidence/334964d/semgrep.json.
- Estado previo y brecha: Workflow definido; nunca ejecutado sobre este contenido.

### POSTRY-006 — close() durante un envío provoca reenvío tras reiniciar
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: close() marca closed=true antes de esperar a los workers; completeJob llama a #assertOpen y lanza después de que el peer ya aceptó.
- Superficie: src/index.js:186, src/index.js:1112-1116, src/index.js:517-594.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-006": job=processing con 1 envío realizado.
- Estado previo y brecha: close() drena antes de marcar cerrado.

### POSTRY-007 — Una entrega más lenta que su lease se envía dos veces
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: No hay renovación de lease; 30 s por defecto frente a hasta 100 destinatarios con timeout de 10 s por comando.
- Superficie: src/index.js:406-441, src/index.js:534-541, src/postgres-queue.js:49-72.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-007": 2 entregas.
- Estado previo y brecha: Heartbeat solo en SQLite.

### POSTRY-010 — DMARC ignora sp= (y pct=)
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: Los subdominios heredan p= en lugar de sp=.
- Superficie: src/domain-auth.js:131-135.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-010".
- Estado previo y brecha: pct= sigue sin aplicarse.

### POSTRY-011 — Resultados SPF no conformes
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: Sin coincidencia devuelve permerror (debe ser neutral); IPv4 mapeada en IPv6 no coincide con ip4; redirect= se evalúa antes que los mecanismos posteriores.
- Superficie: src/domain-auth.js:62-68, src/domain-auth.js:105, src/domain-auth.js:12.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-011" (dos casos); redirect por revisión.
- Estado previo y brecha: neutral e IPv4 mapeada corregidos; redirect= aún se evalúa antes que los mecanismos.

### POSTRY-013 — DKIM falla con oversigning y con canonicalización distinta de relaxed/relaxed
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: Una cabecera listada en h= pero ausente lanza error; solo se acepta relaxed/relaxed y la primera firma.
- Superficie: src/dkim.js:28-37, src/dkim.js:73.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-013"; el resto por revisión.
- Estado previo y brecha: Oversigning corregido. c=simple se acepta pero se canonicaliza como relaxed; h= con espacios se rechaza.

### POSTRY-014 — El cuerpo se convierte a UTF-8 antes de verificar DKIM
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: raw.toString("utf8") altera bytes 8-bit no UTF-8.
- Superficie: src/index.js:1040.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-014": body_hash_mismatch.

### POSTRY-015 — Recepción multi-destinatario no atómica
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: Una transacción por destinatario; si falla el segundo se responde 451 con el primero ya confirmado.
- Superficie: src/postgres-store.js:339-350.
- Evidencia independiente: audit/tests/postgres.audit.mjs "POSTRY-015".

### POSTRY-016 — Rechazo permanente 5xx se reintenta y acaba como failed
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: error.retryable=false no se usa; el job se reencola con todos los destinatarios ya rebotados; smtpTransport.maxAttempts se ignora.
- Superficie: src/postgres-store.js:531-600.
- Evidencia independiente: audit/tests/postgres.audit.mjs "POSTRY-016": estado queued tras 550.
- Estado previo y brecha: 550 total ya rebota; al agotar reintentos PostgreSQL deja failed y destinatarios queued en vez de partial_bounce/bounced.

### POSTRY-017 — sendDraft concurrente envía varias veces
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: Leer, encolar y borrar son operaciones separadas (en SQLite tampoco comparten transacción).
- Superficie: src/postgres-store.js:237-247, src/index.js:329-337.
- Evidencia independiente: audit/tests/postgres.audit.mjs "POSTRY-017": 5 mensajes con 5 llamadas.
- Estado previo y brecha: Paridad de idempotencia: V2-015.

### POSTRY-018 — Buffer sin límite ante respuestas del peer
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: Se acumula todo hasta un salto de línea; el timeout es de inactividad.
- Superficie: src/smtp-transport.js:21-37.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-018": 24 MiB aceptados sin salto de línea.
- Estado previo y brecha: Falta plazo absoluto: V2-007.

### POSTRY-019 — Entrega directa sin filtro de destinos internos
- Severidad original: MEDIUM; reauditoría V2: NOT_FIXED.
- Causa raíz: Los MX que apuntan a loopback, redes privadas o link-local se usan tal cual; si hay auth configurado se enviaría a cualquier MX.
- Superficie: src/smtp-transport.js:178-208.
- Evidencia independiente: Revisión de código; la propia suite entrega por modo directo a un MX 127.0.0.1.
- Estado previo y brecha: SSRF SMTP intacto.

### POSTRY-020 — Cabeceras salientes no conformes
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: To y Subject no se pliegan (línea de 2692 octetos), palabras codificadas >75 caracteres y direcciones no ASCII convertidas en encoded-word sin SMTPUTF8.
- Superficie: src/mime.js:3-25.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-020" (dos casos).
- Estado previo y brecha: Plegado correcto, con dos regresiones: asunto válido que nunca se entrega y direcciones UTF-8 sin SMTPUTF8.

### POSTRY-021 — Rebotes asíncronos ignorados o falsificables
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: Un Content-Type plegado no se reconoce; el backend PostgreSQL no procesa DSN. Un codestinatario conoce el ID del mensaje y puede falsificar el estado de otro (SUSPECTED).
- Superficie: src/dsn.js:2, src/index.js:714-745, src/postgres-store.js:331-352.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-021"; resto por revisión.
- Estado previo y brecha: Content-Type plegado corregido; falsificación reproducida (antes SUSPECTED); PostgreSQL sigue sin DSN.

### POSTRY-022 — Amplificación de memoria al renderizar plantillas
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: No se limita el tamaño del resultado.
- Superficie: src/index.js:352-367, src/postgres-store.js:263-280.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-022": 200 MB desde una plantilla de 10 KB y una variable de 100 KB.
- Estado previo y brecha: Acotado en SQLite; PostgreSQL sin límite y lee miembros heredados ({{constructor}}).

### POSTRY-023 — Sin límites de abuso en recepción
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: Sin tope de RCPT (150 aceptados y 150 copias del MIME), sin rate limit por IP, sin cuotas; 20 conexiones globales monopolizables por un solo cliente.
- Superficie: src/index.js:978-1011, src/postgres-store.js:309-325.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-023".
- Estado previo y brecha: Solo se añadió tope de 100 RCPT. Sin límite por IP, tasa ni cuota.

### POSTRY-029 — Sin estado de entrega incierta; resultados por destinatario no atómicos
- Severidad original: MEDIUM; reauditoría V2: NOT_FIXED.
- Causa raíz: Si la conexión cae tras enviar DATA y antes del 250 se reintenta sin marcar incertidumbre. En modo directo los aceptados se guardan al final del bucle y las actualizaciones no van en una transacción.
- Superficie: src/index.js:528-595, src/postgres-store.js:531-600.
- Evidencia independiente: Revisión de código.
- Estado previo y brecha: Ningún test de los 37 lo cubría.

### POSTRY-030 — El inicio rápido del README falla y el ejemplo no muestra mensajes
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: createProject({tenantId:"local"}) sin crear el tenant lanza "tenant not found". La captura local no llega a ningún buzón, así que el ejemplo y el dashboard quedan vacíos.
- Superficie: README.md:12-23, README.es.md, examples/local-mailbox.mjs:12-22.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-030"; evidence/334964d/tarball-smoke.log (mailbox messages after capture: 0).
- Estado previo y brecha: El README funciona (con resolver inyectado); la CLI y examples/local-mailbox.mjs no pueden completar el flujo local.

### POSTRY-024 — Un job por cada intervalo de sondeo
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: El worker duerme 250 ms también cuando hay cola: techo aproximado de 4 mensajes/s por worker en SQLite.
- Superficie: src/index.js:625-655, src/postgres-store.js:362-385.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-024": 4 de 20 en 1 s.
- Estado previo y brecha: SQLite drena en lotes; PostgreSQL sin cambios.

### POSTRY-025 — Faltan índices para cola y listados
- Severidad original: MEDIUM; reauditoría V2: FIXED.
- Causa raíz: Solo hay índices de buzones; claim y listados hacen SCAN con B-TREE temporal.
- Superficie: src/index.js:65-115.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-025" (EXPLAIN QUERY PLAN).

### POSTRY-026 — Sin borrado, retención ni paginación
- Severidad original: MEDIUM; reauditoría V2: NOT_FIXED.
- Causa raíz: No hay operaciones para eliminar mensajes, correo entrante, buzones o tenants; los listados solo admiten limit<=100 sin cursor.
- Superficie: src/index.js:665-673.
- Evidencia independiente: Revisión de código y OpenAPI.
- Estado previo y brecha: Sin borrado, retención ni paginación.

### POSTRY-027 — Cuerpos y MIME sin cifrar; permisos solo por directorio
- Severidad original: MEDIUM; reauditoría V2: NOT_FIXED.
- Causa raíz: La base queda 0644 dentro de un directorio 0700; el backup se crea con el umask antes del chmod. Sin cifrado ni rotación de claves (limitación ya documentada).
- Superficie: src/index.js:62-64, src/index.js:1100-1109.
- Evidencia independiente: ls de postry-data (postry.sqlite -rw-r--r--); revisión de código.
- Estado previo y brecha: Base legible por otros usuarios si el directorio lo permite; sin cifrado.

### POSTRY-031 — OpenAPI y API real divergen
- Severidad original: MEDIUM; reauditoría V2: PARTIAL.
- Causa raíz: Event devuelve payload en vez de data; Message hereda status enum [queued]; Template name 200 vs 100; PostgreSQL responde 202 a duplicados, 500 (no 409) a buzón repetido y crea drafts con id desconocido (SQLite 404); faltan 400/413/503.
- Superficie: docs/openapi.yaml, src/index.js:665-673, src/postgres-store.js:658-760.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-031"; resto por revisión.
- Estado previo y brecha: Event.data añadido; siguen status enum [queued] heredado, Template name 200 vs 100 y diferencias SQLite/PostgreSQL.

### POSTRY-035 — .env no estaba en .gitignore
- Severidad original: LOW; reauditoría V2: FIXED.
- Causa raíz: En 334964d .env aparece como no rastreado. .gitignore se modificó durante la auditoría (cambio ajeno, no verificado).
- Superficie: .gitignore.
- Evidencia independiente: git status inicial.

### POSTRY-012 — Se acepta una firma que no cubre From
- Severidad original: LOW; reauditoría V2: PARTIAL.
- Causa raíz: h= sin from se valida; x= (caducidad) y longitud mínima de clave no se comprueban.
- Superficie: src/dkim.js:73.
- Evidencia independiente: audit/tests/domain-auth.audit.mjs "POSTRY-012".
- Estado previo y brecha: Exige From; no comprueba x= ni longitud de clave.

### POSTRY-028 — Sin expiración, scopes, rotación ni revocación desde CLI/API
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: Cada clave tiene acceso total al proyecto y solo se revoca por código.
- Superficie: src/index.js:212-237, bin/postry.js.
- Evidencia independiente: Revisión de código.
- Estado previo y brecha: Sin expiración, scopes ni rotación. La revocación funciona.

### POSTRY-032 — El re-claim por lease vencido ignora maxAttempts
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: Un job que tumba o bloquea al worker se reclama sin fin; en PostgreSQL createMimeMessage (firma DKIM) queda fuera del try.
- Superficie: src/index.js:414-424, src/postgres-queue.js:55-66, src/postgres-store.js:534.
- Evidencia independiente: Revisión de código.
- Estado previo y brecha: Pasa de SUSPECTED a CONFIRMED. Con V2-008 genera un bucle permanente.

### POSTRY-033 — Migraciones sin control real de versión
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: schema_migrations se rellena sin condicionar nada; PostgreSQL no tiene tabla de versiones y define postry_jobs dos veces (sin FK en PostgresQueue).
- Superficie: src/index.js:114-139, src/postgres-store.js:62-126, src/postgres-queue.js:19-37.
- Evidencia independiente: Revisión de código.
- Estado previo y brecha: v7 y v8 son marcas vacías; PostgreSQL sin tabla de versiones.

### POSTRY-034 — restore no verifica checksum ni ficheros -wal residuales
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: Un -wal antiguo en el destino podría aplicarse sobre la copia restaurada.
- Superficie: src/index.js:144-160.
- Evidencia independiente: Revisión de código (no reproducido).

### POSTRY-039 — Nodemailer en runtime contra AGENTS.md
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: smtp-server y mailparser lo importan; AGENTS.md lo limita a desarrollo. mailparser 3.15.14 y smtp-server 3.23.4 disponibles.
- Superficie: package.json.
- Evidencia independiente: npm ls; npm outdated.
- Estado previo y brecha: No es un falso positivo: la regla sigue diciendo "solo desarrollo". La autorización del propietario que cita Codex no la he podido verificar.

### POSTRY-040 — Entradas malformadas devuelven 500; se lee el cuerpo antes de autenticar
- Severidad original: LOW; reauditoría V2: PARTIAL.
- Causa raíz: %zz o JSON null producen 500; hasta 1 MiB se bufferiza sin API key.
- Superficie: src/index.js:835, src/index.js:885, src/index.js:918-921.
- Evidencia independiente: audit/tests/engine.audit.mjs "POSTRY-040"; resto por revisión.
- Estado previo y brecha: Sin 500; el cuerpo se sigue leyendo antes de autenticar y ver V2-019.

### POSTRY-041 — Documentos desactualizados
- Severidad original: LOW; reauditoría V2: NOT_VERIFIED.
- Causa raíz: Dicen que no hay drafts, backups o SBOM, ya implementados.
- Superficie: docs/COMPARATIVE_ANALYSIS.md, docs/COMPLIANCE_MATRIX.md, docs/THREAT_MODEL.md, docs/EVIDENCE_INDEX.md.
- Evidencia independiente: Lectura cruzada.

### POSTRY-042 — Sin separación por capas; lógica duplicada entre backends; sin tipos
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: No hay dominio/aplicación/puertos; persistencia, HTTP, SMTP y reglas conviven en dos clases. Complejidad hasta 94, 6,21 % duplicado, sin .d.ts ni TypeScript (97 errores checkJs).
- Superficie: src/index.js, src/postgres-store.js.
- Evidencia independiente: evidence/334964d/eslint.json, tsc.log.
- Estado previo y brecha: La duplicación causa las brechas 007, 022, 024.

### POSTRY-044 — Firma sin timestamp; solo loopback y un destino
- Severidad original: LOW; reauditoría V2: NOT_FIXED.
- Causa raíz: Sin ventana anti-replay; no existen en PostgreSQL.
- Superficie: src/index.js:675-712.
- Evidencia independiente: Revisión de código.
- Estado previo y brecha: Firma de webhook sin timestamp.

### POSTRY-045 — Las pruebas omiten casos y se saltan en silencio
- Severidad original: LOW; reauditoría V2: PARTIAL.
- Causa raíz: npm test sale en verde sin PostgreSQL ni OpenSSL (skips). No hay casos negativos de DMARC/SPF, ni concurrencia o crash; la suite existente no detecta 001-003.
- Superficie: test/.
- Evidencia independiente: Cobertura de ramas 62 % con PostgreSQL (STARTTLS omitido).
- Estado previo y brecha: DKIM solo se prueba dentro del test STARTTLS, contra sí mismo.

### POSTRY-043 — Funciones pedidas no implementadas
- Severidad original: INFO; reauditoría V2: NOT_FIXED.
- Causa raíz: Gmail API, Microsoft Graph, IMAP, OAuth (renovación/revocación), sincronización, adjuntos en la API, ARC, envío autenticado entrante (submission), lista de supresión, anti-spam/phishing y Redis no existen. provider-adapters solo comprueba nombres de métodos. S3 no está integrado en el motor.
- Superficie: src/provider-adapters.js.
- Evidencia independiente: Lectura de código.
- Estado previo y brecha: Alcance no implementado (informativo).

## Hallazgos añadidos en V2

### V2-001 — Cualquier tenant puede secuestrar un dominio sin demostrar propiedad
- Severidad: HIGH; bloquea release: sí; origen: introducido por la remediación.
- Causa raíz: domain es clave primaria global y se reserva al registrar, antes de verificar. No caduca ni puede borrarse.
- Superficie: src/index.js:264, src/postgres-store.js:186.
- Evidencia independiente: tenancy.audit.mjs y postgres.audit.mjs: el propietario recibe 409 "domain is already registered".

### V2-002 — Un solo mensaje entrante congela el motor (ReDoS)
- Severidad: HIGH; bloquea release: sí; origen: preexistente (no detectado en la 1ª auditoría).
- Causa raíz: replace(/[ \t]+$/g) por línea es cuadrático ante espacios seguidos de otro carácter. Se ejecuta de forma síncrona antes de consultar DNS y basta una cabecera DKIM-Signature.
- Superficie: src/dkim.js:21.
- Evidencia independiente: 100 kB: 7,4 s; mensaje de 150 kB por SMTP: bucle de eventos bloqueado 16 s. Por ser cuadrático, 1 MiB serían del orden de minutos (extrapolación).

### V2-016 — La firma y verificación DKIM no son interoperables
- Severidad: HIGH; bloquea release: sí; origen: preexistente (no detectado en la 1ª auditoría).
- Causa raíz: canonicalHeader añade CRLF también a la cabecera DKIM-Signature, contra RFC 6376 §3.7. Postry solo se verifica a sí mismo.
- Superficie: src/dkim.js:26, src/dkim.js:64, src/dkim.js:78.
- Evidencia independiente: evidence/dkim-interop.log: mailauth rechaza la firma de Postry y Postry rechaza la de nodemailer. Quitando ese CRLF las 4 combinaciones pasan (dkim-interop-rootcause.log).

### V2-018 — El modo local por CLI, API y ejemplo ya no puede usarse
- Severidad: HIGH; bloquea release: sí; origen: regresión de la remediación.
- Causa raíz: Toda dirección exige un TXT real. init propone local.test, que nunca resolverá; la CLI no ofrece otra vía.
- Superficie: bin/postry.js:38, examples/local-mailbox.mjs, src/index.js:282.
- Evidencia independiente: evidence/tarball-smoke.log: verify, mailbox y send rechazados en instalación limpia.

### V2-007 — Sin plazo absoluto de sesión SMTP
- Severidad: MEDIUM; bloquea release: no; origen: preexistente, agravado por el heartbeat.
- Causa raíz: Solo hay timeout de inactividad. Un peer que gotea líneas mantiene la sesión; el heartbeat nuevo renueva el lease indefinidamente.
- Superficie: src/smtp-transport.js:90.
- Evidencia independiente: protocol V2-007: sesión abierta tras 4 s con timeoutMs 300.

### V2-008 — Un asunto aceptado por la API nunca se entrega
- Severidad: MEDIUM; bloquea release: sí; origen: regresión de la remediación.
- Causa raíz: foldedHeader lanza si una palabra supera 998 octetos; validateMessage admite asuntos de 998. En PostgreSQL createMimeMessage queda fuera del try.
- Superficie: src/mime.js:29, src/postgres-store.js:691.
- Evidencia independiente: protocol V2-008 (queued con error) y postgres V2-008 (reclamado sin fin).

### V2-010 — Direcciones UTF-8 enviadas sin SMTPUTF8
- Severidad: MEDIUM; bloquea release: no; origen: introducido por la remediación.
- Causa raíz: addressValue admite cualquier no-espacio y el cliente no negocia SMTPUTF8.
- Superficie: src/mime.js:9.
- Evidencia independiente: protocol V2-010.

### V2-011 — Un rechazo de configuración del relay rebota el correo definitivamente
- Severidad: MEDIUM; bloquea release: no; origen: preexistente.
- Causa raíz: Cualquier 5xx en MAIL (p. ej. 530/535) se trata como permanente.
- Superficie: src/smtp-transport.js:8.
- Evidencia independiente: delivery V2-011: bounced al primer intento.

### V2-014 — Una base afectada por POSTRY-004 ya no arranca
- Severidad: MEDIUM; bloquea release: no; origen: introducido por la remediación.
- Causa raíz: La migración 6 aborta ante duplicados sin decir cuáles ni ofrecer herramienta.
- Superficie: src/index.js:163.
- Evidencia independiente: upgrade.audit.mjs V2-014 (base creada con 334964d).

### V2-015 — sendDraft en PostgreSQL rechaza una idempotency key que SQLite reutiliza
- Severidad: LOW; bloquea release: no; origen: introducido por la remediación.
- Causa raíz: Inserta sin consultar el mensaje existente.
- Superficie: src/postgres-store.js:433.
- Evidencia independiente: postgres V2-015: 409.

### V2-019 — Cualquier TypeError interno se devuelve como 400 con su mensaje
- Severidad: LOW; bloquea release: no; origen: introducido por la remediación.
- Causa raíz: handle() mapea TypeError a 400 y expone error.message.
- Superficie: src/index.js:995.
- Evidencia independiente: Inspección.

### V2-020 — Un tenant puede averiguar si una dirección existe
- Severidad: LOW; bloquea release: no; origen: introducido por la remediación.
- Causa raíz: La dirección se inserta en el registro global antes de comprobar el dominio: 409 frente a 403.
- Superficie: src/index.js:348, src/postgres-store.js:260.
- Evidencia independiente: Inspección del orden.

### V2-021 — La propiedad de dominio no caduca ni se revalida
- Severidad: LOW; bloquea release: no; origen: introducido por la remediación.
- Causa raíz: Una vez verificado, se mantiene aunque el TXT desaparezca o el dominio cambie de dueño.
- Superficie: src/index.js:282.
- Evidencia independiente: Inspección.

## Duplicidades y relaciones sin pérdida de IDs

- `POSTRY-005`, `V2-001`, `V2-018`, `V2-020` y `V2-021`: modelo de dominio con reserva global antes de demostrar propiedad, falta de aislamiento del estado pendiente, exención local inexistente, orden que filtra existencia de direcciones y ausencia de revalidación. Son causas relacionadas, pero requieren aceptación independiente.
- `POSTRY-012`, `POSTRY-013`, `V2-016`: parser/canonicalizador DKIM incompleto; `V2-002` es otra causa separada en la canonicalización del cuerpo con complejidad cuadrática.
- `POSTRY-020`, `V2-008`, `V2-010`: contrato de MIME no coincide con validación/negociación SMTP; se separan asunto, cola de PostgreSQL y SMTPUTF8.
- `POSTRY-007`, `POSTRY-029`, `POSTRY-032`, `POSTRY-046`, `V2-007`, `V2-008`: ciclo de vida/reintentos/leases. Son fallos distintos de estado incierto, plazo de sesión, límite de intentos y serialización.
- `POSTRY-008`, `V2-017`: ciclo de errores de `pg.Pool` no cubre clientes en uso y errores asíncronos; los dos escenarios de corte se mantienen trazables.
- `POSTRY-022` y hallazgo ESLint #33: renderización PostgreSQL sin límite y consulta de propiedades heredadas; la parte de propiedad heredada también afecta seguridad de plantillas.
- `POSTRY-037` y hallazgo Semgrep sobre `.npmrc`: son gates de cadena de suministro separados (CI no ejecutado y edad mínima de dependencias ausente).
- `POSTRY-042` conecta varios defectos de paridad (`007`, `016`, `021`, `022`, `024`, `031`), pero no los absorbe: se conservan todos los IDs.

## Hallazgos de herramientas incluidos en el inventario

- ESLint Security: 42 advertencias, clasificadas por la revisión V2 como 38 falsos positivos de contexto y 4 riesgos potenciales (#19, #22, #31 y #33 de `audit/v2/ESLINT_SECURITY_REVIEW.md`). Las cuatro se mantienen abiertas para análisis/corrección; V2-002 no fue detectado por ESLint.
- Semgrep CE 1.189.0: una alerta MEDIUM sobre falta de `min-release-age` en `.npmrc`, dentro de 119 targets según el informe. El JSON de evidencia marca `targets: []`/`total_bytes: 0` pese a `paths.scanned`; la inconsistencia debe resolverse con una nueva ejecución verificable.
- `npm audit`: 0 avisos en la evidencia V2; es una comprobación de advisories de dependencias, no evidencia de ausencia de defectos.

## Barreras de la fase inicial

- `POSTRY_TEST_POSTGRES_URL` no está configurada. El socket Docker está denegado al usuario sandbox; solo se pudo listar contenedores locales con permiso de inspección. No se conectó a una base compartida ni se alteró un contenedor.
- Las pruebas de loopback requieren ejecución con permiso ampliado; se usó solo para los servidores locales de los fixtures. No hubo SMTP público ni correo real.
- `audit/v2/tests/upgrade.audit.mjs` importa `base/src/index.js`, inexistente en el árbol. Hace falta generar una copia desechable de `334964d` para ejecutar esa prueba; el archivo independiente seguirá intacto.
- La prueba PostgreSQL queda pendiente hasta tener un DSN desechable de una instancia Postry local. La remediación no debe afirmar paridad o resiliencia PostgreSQL sin ejecutarla.
