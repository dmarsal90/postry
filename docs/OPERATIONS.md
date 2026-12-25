# Operación

El modo actual requiere un proceso Node activo. CLI: `postry init`, `postry doctor`, `postry start --data-dir PATH --port PORT --smtp-port PORT`, `postry version`. `start` enlaza REST y SMTP solo a `127.0.0.1` y ejecuta el worker local. El SMTP receiver deshabilita AUTH/STARTTLS y solo acepta RCPT de buzones configurados. No hay gestión residente de stop/restart, readiness separado, métricas, límites globales de recursos ni despliegue Docker.

La carpeta de datos se crea con modo 0700 cuando el sistema lo permite. Protege el host y sus backups como datos sensibles; SQLite y cuerpos aún no están cifrados. No compartas el archivo SQLite por red ni ejecutes varias instancias sobre el mismo archivo.
