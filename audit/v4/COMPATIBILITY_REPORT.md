# Compatibilidad V4

Node detectado: v22.22.2; npm: 10.9.7. Node 24 y 26 no están instalados, por lo que no se ejecutó esa matriz. SQLite es el adaptador predeterminado. Ocho pruebas PostgreSQL quedaron omitidas por falta de `POSTRY_TEST_POSTGRES_URL` y acceso al socket Docker.

El cambio PostgreSQL agrega columnas de lease mediante `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` y eleva la versión de esquema a 6. El cifrado `pe2` liga AAD con tenant/proyecto/tabla/fila/campo y conserva lectura `pe1`; la prueba de adaptador PostgreSQL no se pudo ejecutar. Tampoco se pudo comprobar migración/reinicio PostgreSQL. El paquete seco contiene 57 archivos. Falta instalar ese tarball en un proyecto limpio y probar CLI, SDK y quickstart.
