# Pruebas V4

Las regresiones de PostgreSQL se añadieron en `test/postgres-queue.test.js`:

- captura local concurrente bajo una cuota de proyecto;
- dispatcher webhook con endpoint lento y consulta SQL paralela.

Ambas usan `POSTRY_TEST_POSTGRES_URL` y se omiten si no se configura PostgreSQL. Los originales `audit/tests/`, `audit/v2/tests/` y `audit/v3/tests/` permanecen intactos. Para ejecutar: `POSTRY_TEST_POSTGRES_URL=... npm test` con una instancia PostgreSQL aislada y descartable.
