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

La prueba local usa PostgreSQL 17.12 temporal y pools independientes. Estos adaptadores aún no sustituyen la persistencia SQLite de la fachada `Postry`; faltan SMTP entrante/saliente, drafts, alias, plantillas, eventos y la integración de API/CLI.

## Almacenamiento S3 compatible

`S3ObjectStore` firma operaciones PUT/GET/DELETE con AWS Signature Version 4. Cada operación exige `tenantId`, `projectId` y una clave relativa; el adaptador construye el prefijo del scope. Requiere HTTPS salvo endpoints loopback para pruebas.

El test de contrato usa un fixture HTTP loopback y verifica firma, body, tipo MIME y CRUD. No se ha validado contra MinIO ni un servicio S3 real. Faltan multipart uploads, versionado/retención, migración de adjuntos y pruebas de proveedor.

Mantén `accessKeyId` y `secretAccessKey` en un gestor de secretos del host; nunca los incluyas en logs. El motor todavía no cifra el contenido del objeto antes de subirlo.
