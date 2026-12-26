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

La prueba local usa PostgreSQL 17.12 temporal y pools independientes. `PostgresStore` tiene entidades scoped, drafts, alias, plantillas, mensajes entrantes/salientes, eventos y cola. `listenApi()` cubre los flujos HTTP descritos abajo. Estos adaptadores aún no sustituyen la persistencia SQLite de la fachada `Postry`; faltan conectar el listener/transporte SMTP y el CLI.

`PostgresStore.listenApi()` expone en loopback los flujos HTTP de mensajes, mailboxes, drafts, plantillas, aliases, hilos, queue y eventos, y funciona con `PostryClient`. La API SMTP nativa y el CLI siguen usando el backend SQLite; el proceso de worker PostgreSQL todavía se invoca mediante `claimMessage()`/`completeMessage()` desde el código de la aplicación.

## Benchmark de cola

Con PostgreSQL de prueba activo, ejecuta:

```sh
POSTRY_BENCH_POSTGRES_URL='postgres://postry:local-password@127.0.0.1:5432/postry_test' npm run bench:postgres
```

Variables opcionales: `POSTRY_BENCH_COUNT` (100 por defecto, máximo 10000) y `POSTRY_BENCH_WORKERS` (4 por defecto, máximo 64). El comando crea un tenant temporal, mide enqueue y drain con workers concurrentes, imprime versión Node/PostgreSQL, cantidad, throughput y p50/p95 de enqueue, y borra las filas del tenant temporal al terminar. No imprime la URL de conexión.

Compara resultados solo con el mismo hardware, imagen de PostgreSQL, cantidad y configuración; este comando no fija SLO por sí solo.

## Almacenamiento S3 compatible

`S3ObjectStore` firma operaciones PUT/GET/DELETE con AWS Signature Version 4. Cada operación exige `tenantId`, `projectId` y una clave relativa; el adaptador construye el prefijo del scope. Requiere HTTPS salvo endpoints loopback para pruebas.

El test de contrato usa un fixture HTTP loopback y verifica firma, body, tipo MIME y CRUD. No se ha validado contra MinIO ni un servicio S3 real. Faltan multipart uploads, versionado/retención, migración de adjuntos y pruebas de proveedor.

Mantén `accessKeyId` y `secretAccessKey` en un gestor de secretos del host; nunca los incluyas en logs. El motor todavía no cifra el contenido del objeto antes de subirlo.
