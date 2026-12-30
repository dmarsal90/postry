# Perfil escalable

## Store y cola PostgreSQL

`PostgresStore` agrega un store asíncrono para tenants, proyectos, API keys, mailboxes y mensajes salientes. `send()` persiste el mensaje y el job en una sola transacción; las claves idempotentes están scopiadas por proyecto. `claimMessage()` usa `PostgresQueue`, que reclama trabajos con `FOR UPDATE SKIP LOCKED`, leases y reintentos.

`maxPendingJobs` aplica backpressure por proyecto. El envío serializa la comprobación de cola bloqueando la fila del proyecto, y `failMessage()` actualiza job y mensaje en una transacción.

```js
const store = new PostgresStore({ connectionString: process.env.POSTRY_DATABASE_URL });
await store.migrate();
const key = await store.createApiKey({ tenantId, projectId, name: 'worker key' });
const queued = await store.send({ apiKey: key.secret, from, to, subject, text, idempotencyKey });
const claimed = await store.claimMessage({ workerId: 'worker-1' });
await store.completeMessage({ tenantId, projectId, jobId: claimed.id, workerId: claimed.workerId });
```

`PostgresStore` implementa entidades scoped, drafts, alias, plantillas, mensajes entrantes/salientes, eventos y cola. Las pruebas V5 ejecutan los mismos escenarios en SQLite y PostgreSQL 17.12 (`audit/v5/TEST_RESULTS.md`). La fachada `Postry` mantiene SQLite como backend predeterminado; no hay migración automática entre motores.

`PostgresStore.listenApi()` expone en loopback los flujos HTTP de mensajes, mailboxes, drafts, plantillas, aliases, hilos, queue y eventos, y funciona con `PostryClient`. `listenSmtp()` recibe solo en loopback, acepta mailboxes/aliases configurados y persiste cada mensaje antes del `250`. `deliverNext()` usa el transporte SMTP propio y `startWorker()` ejecuta la cola; sin `smtpTransport`, captura los mensajes localmente. El listener es el mismo que el de SQLite (SPF, DKIM, DMARC, STARTTLS y límites de tasa por IP); en PostgreSQL solo admite loopback.

El CLI acepta `--backend postgres` y requiere `POSTRY_DATABASE_URL`:

```sh
POSTRY_DATABASE_URL='postgres://postry:local-password@127.0.0.1:5432/postry' node bin/postry.js init --backend postgres --key-file ./postry.key
POSTRY_DATABASE_URL='postgres://postry:local-password@127.0.0.1:5432/postry' node bin/postry.js start --backend postgres
```

El CLI enlaza API y SMTP a loopback. Sin configuración explícita de transporte, los envíos se capturan en PostgreSQL y no salen a Internet.

## Benchmark de cola

Con PostgreSQL de prueba activo, ejecuta:

```sh
POSTRY_BENCH_POSTGRES_URL='postgres://postry:local-password@127.0.0.1:5432/postry_test' npm run bench:postgres
```

Variables opcionales: `POSTRY_BENCH_COUNT` (100 por defecto, máximo 10000) y `POSTRY_BENCH_WORKERS` (4 por defecto, máximo 64). El comando crea un tenant temporal, mide enqueue y drain con workers concurrentes, imprime versión Node/PostgreSQL, cantidad, throughput y p50/p95 de enqueue, y borra las filas del tenant temporal al terminar. No imprime la URL de conexión.

Compara resultados solo con el mismo hardware, imagen de PostgreSQL, cantidad y configuración; este comando no fija SLO por sí solo.

## Almacenamiento S3 compatible

`S3ObjectStore` firma operaciones PUT/GET/DELETE con AWS Signature Version 4. Cada operación exige `tenantId`, `projectId` y una clave relativa; el adaptador construye el prefijo del scope. Requiere HTTPS salvo endpoints loopback para pruebas.

El test de contrato usa un fixture HTTP loopback y verifica firma, body, tipo MIME y CRUD. Además se ha probado contra SeaweedFS 4.59 en loopback (`audit/v6/tests/s3.audit.mjs`, con `POSTRY_TEST_S3_ENDPOINT`; no corre en CI); no contra un proveedor gestionado. La CLI lo conecta con la sección `s3` de su [configuración](OPERATIONS.md#adjuntos-en-s3). Faltan multipart uploads, versionado/retención, migración de adjuntos y pruebas de proveedor.

Mantén `accessKeyId` y `secretAccessKey` en un gestor de secretos del host; nunca los incluyas en logs. El motor todavía no cifra el contenido del objeto antes de subirlo.
