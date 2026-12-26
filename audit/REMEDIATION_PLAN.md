# Plan de remediación (para Codex)

Commit base: `334964d54c127eae773303a9f1f87dc9466a26f5`. **Antes de empezar:** el árbol tiene cambios sin commit de otro proceso (CI, ESLint, licencias, .gitignore, .npmignore); revisarlos primero porque pueden solaparse con 035-038.

Reglas: una corrección por commit; primero copiar la prueba de `audit/tests/` a `test/` y verla fallar; los cambios de persistencia requieren migración y prueba de reinicio; no enviar correo real.

Ejecutar las pruebas de auditoría: `node --test audit/tests/*.audit.mjs` (PostgreSQL desechable en `POSTRY_TEST_POSTGRES_URL`). No modificarlas para que pasen.


## P0 — Antes de cualquier otra cosa

### POSTRY-001 [HIGH] · bloquea release — SPF ignora el prefijo CIDR de ip4/ip6
- Archivos: `src/domain-auth.js:69-80`
- Cambio: Aplicar cidr4/cidr6 capturados en la rama ip4/ip6.
- Aceptación: Tabla de casos ip4/ip6 dentro y fuera de rango.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-001": 192.0.2.55 contra ip4:192.0.2.0/24 da fail.

### POSTRY-002 [HIGH] · bloquea release — Alineación DMARC entre dominios no relacionados bajo sufijos públicos
- Archivos: `src/domain-auth.js:125`, `src/domain-auth.js:139-145`, `src/index.js:973`
- Cambio: Usar la Public Suffix List (la dependencia transitiva tlds no es una PSL; fijar una librería PSL) o implementar DNS Tree Walk de DMARCbis.
- Aceptación: attacker.co.uk no alinea con victim.co.uk sin configuración adicional.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-002" (result=pass, spfAligned=true).

### POSTRY-003 [HIGH] · bloquea release — DMARC p=reject se esquiva con dos direcciones en From
- Archivos: `src/index.js:1035-1046`
- Cambio: Rechazar (550) mensajes sin exactamente una cabecera From con una sola dirección cuando verifyDmarc está activo.
- Aceptación: Los tres casos (lista, cabecera duplicada, sin From) se rechazan con DMARC activo.
- Regresión: audit/tests/domain-auth.audit.mjs "a second From address" (mensaje almacenado, dmarc=none).

### POSTRY-004 [HIGH] · bloquea release — Otro tenant puede romper la entrega a una dirección ajena
- Archivos: `src/index.js:239-261`, `src/postgres-store.js:170-199`
- Cambio: Espacio de nombres único para direcciones (una tabla addresses o comprobación cruzada dentro de la misma transacción/constraint) en ambos backends, con migración que detecte duplicados.
- Aceptación: Crear mailbox o alias sobre cualquier dirección ya usada devuelve 409 en ambos backends, también en concurrencia; el RCPT original sigue dando 250.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-004" (SQLite: 550 en el alias de la víctima); audit/tests/postgres.audit.mjs "POSTRY-004".

### POSTRY-005 [HIGH] · bloquea release — Sin verificación de dominio ni de remitente autorizado
- Archivos: `src/index.js:239-261`, `src/index.js:369-404`, `src/index.js:529`, `src/postgres-store.js:170-181`
- Cambio: Modelo de dominios verificados por DNS (TXT) por tenant/proyecto; exigirlo en send, sendDraft, createMailbox y createAlias; DKIM por dominio. Si se decide producto mono-tenant, documentarlo y no anunciar aislamiento entre tenants.
- Aceptación: Enviar o registrar direcciones de un dominio no verificado por el proyecto devuelve 403.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-005"; inspección: no existe modelo de dominios.

### POSTRY-008 [HIGH] · bloquea release — El proceso muere al caerse una conexión inactiva de PostgreSQL
- Archivos: `src/postgres-store.js:49`, `src/postgres-queue.js:14`
- Cambio: Registrar pool.on("error") (sin volcar datos) cuando el pool es propio y documentarlo para pools inyectados.
- Aceptación: La prueba POSTRY-008 pasa y la siguiente consulta funciona.
- Regresión: audit/tests/postgres.audit.mjs "POSTRY-008": pg_terminate_backend tumba el proceso.

### POSTRY-038 [HIGH] · bloquea release — No hay licencia de distribución aprobada
- Archivos: `package.json`, `docs/LICENCIA_PROPIETARIA_BORRADOR.md`
- Cambio: Decidir licencia, revisión legal, incluir LICENSE y avisos de terceros.
- Aceptación: LICENSE aprobada en el tarball.
- Regresión: package.json; el borrador; tarball-files.txt.

### POSTRY-046 [HIGH] · bloquea release — Errores temporales se convierten en rebote definitivo en segundos
- Archivos: `src/index.js:573-579`, `src/index.js:600-601`, `src/postgres-store.js:46`, `src/postgres-store.js:555-562`
- Cambio: Backoff exponencial con jitter y ventana total de días (configurable); conservar el mensaje para reenvío manual.
- Aceptación: Con 451 continuado el job sigue en cola horas/días y los intervalos crecen.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-046": bounced tras 6 s de respuestas 451.

### POSTRY-009 [MEDIUM] · bloquea release — Una request-target malformada tumba la API sin autenticación
- Archivos: `src/postgres-store.js:679`
- Cambio: Envolver el parseo y responder 400; añadir un catch global al handler en ambos backends.
- Aceptación: La prueba POSTRY-009 pasa y responde 400.
- Regresión: audit/tests/postgres.audit.mjs "POSTRY-009": GET //[ provoca TypeError no capturado.

### POSTRY-036 [MEDIUM] · bloquea release — Sin lista blanca "files": npm pack incluye lo que haya en el árbol
- Archivos: `package.json`, `.npmignore`
- Cambio: Añadir "files" en package.json y comprobar el listado en CI.
- Aceptación: El pack contiene solo bin, src, dashboard y documentos públicos.
- Regresión: evidence/334964d/pack-realtree.json y pack-dry.log.

### POSTRY-037 [MEDIUM] · bloquea release — El commit auditado no tiene SAST en CI
- Archivos: `.github/workflows/ci.yml`, `docs/SAST_SETUP.md`
- Cambio: Fusionar el workflow y conservar una ejecución revisada sobre el commit candidato.
- Aceptación: Run de CI con CodeQL y Semgrep en verde sobre el SHA del release.
- Regresión: evidence/334964d/semgrep.json.


## P1 — Antes de una beta

### POSTRY-006 [MEDIUM] · bloquea release — close() durante un envío provoca reenvío tras reiniciar
- Archivos: `src/index.js:186`, `src/index.js:1112-1116`, `src/index.js:517-594`
- Cambio: Drenar workers antes de marcar cerrado, o no exigir estado abierto en las escrituras de cierre de un job en vuelo.
- Aceptación: La prueba POSTRY-006 pasa.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-006": job=processing con 1 envío realizado.

### POSTRY-007 [MEDIUM] · bloquea release — Una entrega más lenta que su lease se envía dos veces
- Archivos: `src/index.js:406-441`, `src/index.js:534-541`, `src/postgres-queue.js:49-72`
- Cambio: Heartbeat de lease durante la entrega y persistir cada destinatario aceptado en cuanto responde el peer.
- Aceptación: La prueba POSTRY-007 pasa.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-007": 2 entregas.

### POSTRY-010 [MEDIUM] — DMARC ignora sp= (y pct=)
- Archivos: `src/domain-auth.js:131-135`
- Cambio: Aplicar sp cuando el registro viene del dominio organizacional.
- Aceptación: La prueba POSTRY-010 pasa.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-010".

### POSTRY-011 [MEDIUM] — Resultados SPF no conformes
- Archivos: `src/domain-auth.js:62-68`, `src/domain-auth.js:105`, `src/domain-auth.js:12`
- Cambio: Corregir los tres casos y añadir la suite openspf.
- Aceptación: Pruebas POSTRY-011 más caso redirect.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-011" (dos casos); redirect por revisión.

### POSTRY-013 [MEDIUM] — DKIM falla con oversigning y con canonicalización distinta de relaxed/relaxed
- Archivos: `src/dkim.js:28-37`, `src/dkim.js:73`
- Cambio: Tratar ausentes como cadena vacía, soportar simple, evaluar todas las firmas.
- Aceptación: La prueba POSTRY-013 y vectores simple pasan.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-013"; el resto por revisión.

### POSTRY-014 [MEDIUM] — El cuerpo se convierte a UTF-8 antes de verificar DKIM
- Archivos: `src/index.js:1040`
- Cambio: Verificar sobre Buffer.
- Aceptación: La prueba POSTRY-014 pasa.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-014": body_hash_mismatch.

### POSTRY-015 [MEDIUM] · bloquea release — Recepción multi-destinatario no atómica
- Archivos: `src/postgres-store.js:339-350`
- Cambio: Una sola transacción para todos los destinatarios, como en SQLite.
- Aceptación: La prueba POSTRY-015 pasa.
- Regresión: audit/tests/postgres.audit.mjs "POSTRY-015".

### POSTRY-016 [MEDIUM] — Rechazo permanente 5xx se reintenta y acaba como failed
- Archivos: `src/postgres-store.js:531-600`
- Cambio: Compartir la máquina de estados con SQLite.
- Aceptación: La prueba POSTRY-016 pasa y hay paridad entre backends.
- Regresión: audit/tests/postgres.audit.mjs "POSTRY-016": estado queued tras 550.

### POSTRY-017 [MEDIUM] — sendDraft concurrente envía varias veces
- Archivos: `src/postgres-store.js:237-247`, `src/index.js:329-337`
- Cambio: Borrar el draft (DELETE ... RETURNING) y encolar en la misma transacción.
- Aceptación: La prueba POSTRY-017 pasa.
- Regresión: audit/tests/postgres.audit.mjs "POSTRY-017": 5 mensajes con 5 llamadas.

### POSTRY-018 [MEDIUM] — Buffer sin límite ante respuestas del peer
- Archivos: `src/smtp-transport.js:21-37`
- Cambio: Limitar línea y respuesta total (p. ej. 64 KiB) y fijar plazo absoluto por sesión.
- Aceptación: La prueba POSTRY-018 pasa.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-018": 24 MiB aceptados sin salto de línea.

### POSTRY-019 [MEDIUM] — Entrega directa sin filtro de destinos internos
- Archivos: `src/smtp-transport.js:178-208`
- Cambio: Resolver y bloquear rangos no públicos (con opt-in para pruebas), conectar a la IP validada, ignorar auth en modo directo.
- Aceptación: Prueba: MX a 10.0.0.1 y 127.0.0.1 se rechaza sin opt-in.
- Regresión: Revisión de código; la propia suite entrega por modo directo a un MX 127.0.0.1.

### POSTRY-020 [MEDIUM] — Cabeceras salientes no conformes
- Archivos: `src/mime.js:3-25`
- Cambio: Plegar cabeceras, trocear encoded-words, rechazar local-part no ASCII o negociar SMTPUTF8.
- Aceptación: Las dos pruebas pasan.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-020" (dos casos).

### POSTRY-021 [MEDIUM] — Rebotes asíncronos ignorados o falsificables
- Archivos: `src/dsn.js:2`, `src/index.js:714-745`, `src/postgres-store.js:331-352`
- Cambio: Parsear el DSN por partes MIME, exigir remitente nulo y VERP, implementar en PostgreSQL y añadir supresión.
- Aceptación: DSN plegado actualiza estado en ambos backends.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-021"; resto por revisión.

### POSTRY-022 [MEDIUM] — Amplificación de memoria al renderizar plantillas
- Archivos: `src/index.js:352-367`, `src/postgres-store.js:263-280`
- Cambio: Calcular y limitar el tamaño antes de sustituir (p. ej. 1 MiB); usar solo propiedades propias.
- Aceptación: La prueba POSTRY-022 pasa (413).
- Regresión: audit/tests/engine.audit.mjs "POSTRY-022": 200 MB desde una plantilla de 10 KB y una variable de 100 KB.

### POSTRY-023 [MEDIUM] · bloquea release — Sin límites de abuso en recepción
- Archivos: `src/index.js:978-1011`, `src/postgres-store.js:309-325`
- Cambio: Tope de RCPT, conexiones y tasa por IP, cuota por buzón y timeouts.
- Aceptación: La prueba POSTRY-023 y pruebas de límite por IP pasan.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-023".

### POSTRY-029 [MEDIUM] · bloquea release — Sin estado de entrega incierta; resultados por destinatario no atómicos
- Archivos: `src/index.js:528-595`, `src/postgres-store.js:531-600`
- Cambio: Marcar el destinatario como in_flight antes de DATA, estado uncertain si no llega respuesta, y transacción por resultado.
- Aceptación: Pruebas con corte tras DATA y kill del proceso a mitad de bucle.
- Regresión: Revisión de código.

### POSTRY-030 [MEDIUM] · bloquea release — El inicio rápido del README falla y el ejemplo no muestra mensajes
- Archivos: `README.md:12-23`, `README.es.md`, `examples/local-mailbox.mjs:12-22`
- Cambio: Corregir el snippet, ejecutarlo en CI y aclarar o implementar el enrutado de la captura local.
- Aceptación: El README se ejecuta en CI desde el tarball.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-030"; evidence/334964d/tarball-smoke.log (mailbox messages after capture: 0).

### POSTRY-035 [LOW] — .env no estaba en .gitignore
- Archivos: `.gitignore`
- Cambio: Ignorar .env y .env.*.
- Aceptación: git check-ignore .env tiene éxito.
- Regresión: git status inicial.


## P2 — Antes de 1.0

### POSTRY-024 [MEDIUM] — Un job por cada intervalo de sondeo
- Archivos: `src/index.js:625-655`, `src/postgres-store.js:362-385`
- Cambio: Reprogramar de inmediato mientras haya trabajo, con concurrencia configurable.
- Aceptación: La prueba POSTRY-024 pasa.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-024": 4 de 20 en 1 s.

### POSTRY-025 [MEDIUM] — Faltan índices para cola y listados
- Archivos: `src/index.js:65-115`
- Cambio: Migración 6 con índices sobre jobs, messages, inbound_messages, delivery_events y api_keys(digest ya es único; consultar por digest).
- Aceptación: EXPLAIN sin SCAN; prueba de reinicio con la migración.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-025" (EXPLAIN QUERY PLAN).

### POSTRY-026 [MEDIUM] — Sin borrado, retención ni paginación
- Archivos: `src/index.js:665-673`
- Cambio: Borrado por recurso, política de retención y paginación por cursor.
- Aceptación: Pruebas de borrado en cascada y de paginación.
- Regresión: Revisión de código y OpenAPI.

### POSTRY-027 [MEDIUM] — Cuerpos y MIME sin cifrar; permisos solo por directorio
- Archivos: `src/index.js:62-64`, `src/index.js:1100-1109`
- Cambio: chmod 0600 al crear la base, crear el backup con umask restrictivo y definir cifrado.
- Aceptación: Permisos 0600 verificados por prueba.
- Regresión: ls de postry-data (postry.sqlite -rw-r--r--); revisión de código.

### POSTRY-031 [MEDIUM] — OpenAPI y API real divergen
- Archivos: `docs/openapi.yaml`, `src/index.js:665-673`, `src/postgres-store.js:658-760`
- Cambio: Alinear y añadir prueba de contrato contra ambos backends.
- Aceptación: Validación de respuestas contra el esquema en CI.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-031"; resto por revisión.

### POSTRY-012 [LOW] — Se acepta una firma que no cubre From
- Archivos: `src/dkim.js:73`
- Cambio: Exigir from en h=, comprobar x= y claves >=1024 bits.
- Aceptación: La prueba POSTRY-012 pasa.
- Regresión: audit/tests/domain-auth.audit.mjs "POSTRY-012".

### POSTRY-028 [LOW] — Sin expiración, scopes, rotación ni revocación desde CLI/API
- Archivos: `src/index.js:212-237`, `bin/postry.js`
- Cambio: expires_at, scopes mínimos y comandos de gestión.
- Aceptación: Pruebas de expiración y scope.
- Regresión: Revisión de código.

### POSTRY-032 [LOW] — El re-claim por lease vencido ignora maxAttempts
- Archivos: `src/index.js:414-424`, `src/postgres-queue.js:55-66`, `src/postgres-store.js:534`
- Cambio: Comprobar intentos al reclamar y capturar errores de construcción.
- Aceptación: Prueba de job que siempre lanza.
- Regresión: Revisión de código.

### POSTRY-033 [LOW] — Migraciones sin control real de versión
- Archivos: `src/index.js:114-139`, `src/postgres-store.js:62-126`, `src/postgres-queue.js:19-37`
- Cambio: Migraciones numeradas y transaccionales.
- Aceptación: Prueba de actualización desde cada versión.
- Regresión: Revisión de código.

### POSTRY-034 [LOW] — restore no verifica checksum ni ficheros -wal residuales
- Archivos: `src/index.js:144-160`
- Cambio: Rechazar destinos con -wal/-shm, aceptar sha256 esperado y ejecutar foreign_key_check.
- Aceptación: Prueba con -wal residual.
- Regresión: Revisión de código (no reproducido).

### POSTRY-039 [LOW] — Nodemailer en runtime contra AGENTS.md
- Archivos: `package.json`
- Cambio: Actualizar la regla o sustituir dependencias; evaluar las versiones de parche.
- Aceptación: AGENTS.md coherente.
- Regresión: npm ls; npm outdated.

### POSTRY-040 [LOW] — Entradas malformadas devuelven 500; se lee el cuerpo antes de autenticar
- Archivos: `src/index.js:835`, `src/index.js:885`, `src/index.js:918-921`
- Cambio: Autenticar primero y mapear URIError/TypeError a 400.
- Aceptación: La prueba POSTRY-040 pasa.
- Regresión: audit/tests/engine.audit.mjs "POSTRY-040"; resto por revisión.

### POSTRY-041 [LOW] — Documentos desactualizados
- Archivos: `docs/COMPARATIVE_ANALYSIS.md`, `docs/COMPLIANCE_MATRIX.md`, `docs/THREAT_MODEL.md`, `docs/EVIDENCE_INDEX.md`
- Cambio: Actualizar con SHA y fecha.
- Aceptación: Revisión sin contradicciones.
- Regresión: Lectura cruzada.

### POSTRY-042 [LOW] — Sin separación por capas; lógica duplicada entre backends; sin tipos
- Archivos: `src/index.js`, `src/postgres-store.js`
- Cambio: Extraer núcleo de estados/validación compartido y un router HTTP único; publicar tipos.
- Aceptación: Paridad probada con una misma suite en ambos backends.
- Regresión: evidence/334964d/eslint.json, tsc.log.

### POSTRY-044 [LOW] — Firma sin timestamp; solo loopback y un destino
- Archivos: `src/index.js:675-712`
- Cambio: Firmar timestamp.body y documentar verificación.
- Aceptación: Prueba de rechazo de firma antigua.
- Regresión: Revisión de código.

### POSTRY-045 [LOW] — Las pruebas omiten casos y se saltan en silencio
- Archivos: `test/`
- Cambio: Fallar en CI si hay skips; incorporar las pruebas de audit/tests tras corregir.
- Aceptación: CI sin skips y con las pruebas de regresión.
- Regresión: Cobertura de ramas 62 % con PostgreSQL (STARTTLS omitido).


## P3 — Informativo

### POSTRY-043 [INFO] — Funciones pedidas no implementadas
- Archivos: `src/provider-adapters.js`
- Cambio: Documentar como no soportado.
- Aceptación: README con matriz de capacidades.
- Regresión: Lectura de código.
