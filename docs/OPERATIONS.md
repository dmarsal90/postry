# Operación

El modo actual requiere un proceso Node activo. Los comandos están en [CLI](#cli). El dashboard optativo está en `/dashboard`; las API keys se mantienen en memoria de la página. Para seleccionar PostgreSQL usa `POSTRY_DATABASE_URL` con `--backend postgres`; API y SMTP continúan enlazados a loopback. La API de aplicación no expone SMTP AUTH. En la fachada SQLite, el listener puede anunciar STARTTLS si recibe `key` y `cert`; un listener público requiere `allowPublicSmtp: true`, TLS y SPF/DMARC configurados. Por defecto solo acepta RCPT de mailboxes registrados, no hace relay y persiste MIME antes de responder 250. El transporte de salida propio resuelve MX y envía directo por SMTP cuando se configura; las pruebas de fase no usan un relay de proveedor. Consulta [la guía de staging SMTP](SMTP_STAGING.md). No hay despliegue automatizado.

La carpeta de datos se crea con modo 0700 cuando el sistema lo permite (en Windows no: ver [permisos](BACKUP_RESTORE.md#permisos-en-windows)). Protege el host y sus backups como datos sensibles; los cuerpos solo se cifran si el integrador configura `encryption`. No compartas el archivo SQLite por red ni ejecutes varias instancias sobre el mismo archivo.

El rendimiento de SQLite depende sobre todo de lo que tarde el disco en hacer `fsync`: cada mensaje supone varios commits y Postry usa `synchronous=FULL` para que un corte de luz no pierda correo aceptado. En un disco lento, pon la carpeta de datos en otro más rápido; con varios procesos sobre la misma base, además, pueden aparecer errores `database is locked`.

## CLI

Todos admiten `--config FILE`, `--backend sqlite|postgres` (con `POSTRY_DATABASE_URL`) y `--data-dir PATH`; las opciones mandan sobre el archivo.

| Comando | Qué hace |
|---|---|
| `init`, `key create\|rotate\|revoke` | Primer proyecto y claves. `init`, `create` y `rotate` exigen `--key-file` (archivo nuevo, permisos `600`); la clave nunca sale por consola |
| `start [--port N] [--smtp-port N]` | API y receptor SMTP en loopback, más el worker |
| `stop` | Para el `start` de ese directorio por un socket local, y espera a que cierre |
| `health [--port N]` | Consulta `/api/v1/ready`; sale con 1 si no está listo |
| `config validate` | Comprueba el archivo sin abrir la base ni conectar |
| `migrate` | Aplica las migraciones (los demás comandos también lo hacen al abrir) |
| `backup --out FILE`, `restore --from FILE --data-dir PATH [--sha256 H]` | Solo SQLite; en PostgreSQL, `pg_dump`/`pg_restore`. Con `--encryption-key-file FILE` van cifrados |
| `export --project ID --out FILE [--tenant ID]` | Mensajes, correo recibido, eventos y adjuntos de un proyecto en un archivo nuevo (`600`, en claro) |
| `purge --older-than-days N` | Borra para siempre lo anterior a N días; ver [retención](#retención) |
| `domains list\|add\|verify`, `mailboxes list\|add`, `queue` | Con la clave en `POSTRY_API_KEY`, nunca como argumento |
| `domain-check`, `doctor`, `version` | Diagnóstico |

### Retención

`postry purge --older-than-days N` borra del proyecto de `POSTRY_API_KEY` (permiso `manage`) el correo saliente finalizado, el entrante y los eventos anteriores a N días, con sus adjuntos. No se puede deshacer: haz antes un backup si quieres conservarlos. No toca el correo en cola ni la auditoría, y no borra las copias ya hechas.

No hay retención automática: prográmalo con cron o con el Programador de tareas. Ejemplo diario, con la clave en un archivo que solo lee esa cuenta:

```
15 3 * * * POSTRY_API_KEY="$(cat /etc/postry/purge.key)" postry purge --older-than-days 90 --data-dir /var/lib/postry
```

Con PostgreSQL necesita la sección [`s3`](#adjuntos-en-s3) para borrar adjuntos: sin ella, si hay alguno, el comando falla sin borrar nada. Si algún objeto no se puede borrar, los registros quedan purgados, se intentan los demás y el comando termina con error indicando cuántos quedaron.

### Adjuntos en S3

Solo con `--backend postgres`; SQLite guarda los ficheros junto a la base. En el archivo de configuración:

```json
{
  "backend": "postgres",
  "s3": {
    "endpoint": "https://s3.example.com",
    "region": "us-east-1",
    "bucket": "postry-adjuntos",
    "accessKeyIdEnv": "POSTRY_S3_ACCESS_KEY_ID",
    "secretAccessKeyEnv": "POSTRY_S3_SECRET_ACCESS_KEY"
  }
}
```

El bucket debe existir. Se usan rutas `endpoint/bucket/clave`, HTTPS obligatorio salvo en loopback y 30 s de límite por petición. La CLI no configura `encryption`, así que los adjuntos que escriba van en claro: activa el cifrado en el proveedor. Si el almacén no responde al entregar, el mensaje se difiere y se reintenta como cualquier fallo temporal; si el objeto no existe o está alterado, rebota. Los adjuntos no se migran entre almacenes.

### Archivo de configuración

JSON; las claves desconocidas se rechazan y las rutas relativas parten de la carpeta del archivo.

```json
{
  "dataDir": "postry-data",
  "api": { "port": 3000 },
  "smtp": { "port": 2525 },
  "delivery": {
    "mode": "relay",
    "host": "smtp.example.com",
    "secure": "required-starttls",
    "username": "postry",
    "passwordEnv": "POSTRY_RELAY_PASSWORD"
  }
}
```

- Sin `delivery`, o con `"mode": "capture"`, **no sale correo**.
- `relay` admite `port`, `secure` (`tls`, `required-starttls` por defecto, `starttls`), `name` y `dkim`. Con contraseña no se admite `starttls` oportunista.
- `direct` entrega en el MX de cada destinatario y exige `name` (el nombre del EHLO). `dkim`: `{ "domain", "selector", "privateKeyFile" }`.
- Para enviar de verdad, el dominio del remitente tiene que estar verificado (`domains add` y `domains verify`); las direcciones `.test` solo sirven en captura.
- Los listeners siguen limitados a loopback. El cifrado en reposo, los webhooks internos y submission no se configuran desde la CLI.
