# Perfil escalable

## Cola PostgreSQL

`PostgresQueue` agrega una cola durable en PostgreSQL con leases y claims concurrentes mediante `FOR UPDATE SKIP LOCKED`. El worker conserva un scope explícito de tenant/proyecto, reintenta según intentos y recupera leases vencidos. Usa el driver `pg` fijado en el lockfile.

```js
const queue = new PostgresQueue({ connectionString: process.env.POSTRY_DATABASE_URL });
await queue.migrate();
const job = await queue.enqueue({ tenantId, projectId, payload: { messageId } });
const claimed = await queue.claim({ workerId: 'worker-1' });
await queue.complete({ tenantId, projectId, jobId: claimed.id, workerId: claimed.workerId });
```

La prueba local usa PostgreSQL 17.12 temporal y dos pools independientes. Este adaptador aún no sustituye la persistencia SQLite de `Postry`; falta la paridad del store completo y su integración en la fachada.

## Almacenamiento S3 compatible

`S3ObjectStore` firma operaciones PUT/GET/DELETE con AWS Signature Version 4. Cada operación exige `tenantId`, `projectId` y una clave relativa; el adaptador construye el prefijo del scope. Requiere HTTPS salvo endpoints loopback para pruebas.

El test de contrato usa un fixture HTTP loopback y verifica firma, body, tipo MIME y CRUD. No se ha validado contra MinIO ni un servicio S3 real. Faltan multipart uploads, versionado/retención, migración de adjuntos y pruebas de proveedor.

Mantén `accessKeyId` y `secretAccessKey` en un gestor de secretos del host; nunca los incluyas en logs. El motor todavía no cifra el contenido del objeto antes de subirlo.
