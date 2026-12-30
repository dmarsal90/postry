# Backup y restauración

El motor expone backup y restauración consistente de SQLite desde la API Node. No copies el archivo activo con `cp`: puede haber un WAL abierto.

```js
const snapshot = await postry.backup({ destination: '/var/backups/postry/snapshot.sqlite' });
console.log(snapshot.sha256, snapshot.sizeBytes);

const restored = await Postry.restore({
  backupPath: snapshot.path,
  dataDir: '/var/lib/postry-restored',
  sha256: snapshot.sha256,
});
```

`backup()` ejecuta `VACUUM INTO`, crea el archivo con modo `0600` cuando el sistema lo permite y devuelve su SHA-256. Rechaza sobreescribir el destino. `Postry.restore()` exige un directorio de destino sin una base con el mismo nombre, comprueba `PRAGMA integrity_check` antes de copiar y abre la base restaurada mediante las migraciones normales. La restauración no borra archivos existentes.

`restore` rechaza un SHA-256 distinto del indicado y un destino con restos `-wal`, `-shm` o `-journal`. Sin clave, el snapshot no va cifrado (los cuerpos siguen cifrados si usas `encryption`). No hay RPO/RTO, backup remoto ni recuperación crash-consistent probados todavía.

## Backup cifrado

```bash
node -e "require('fs').writeFileSync('backup.key', require('crypto').randomBytes(32).toString('base64'), { flag: 'wx', mode: 0o600 })"
postry backup --data-dir ./data --out ./snapshot.bak --encryption-key-file ./backup.key
postry restore --from ./snapshot.bak --data-dir ./restaurado --encryption-key-file ./backup.key
```

Desde Node, `backup` y `restore` reciben `encryptionKey`, un `Buffer` de 32 bytes. El resultado es un único archivo AES-256-GCM con la base y los adjuntos; la clave de cada archivo se deriva de la tuya con una sal aleatoria. Con una clave errónea o un byte alterado, `restore` falla sin crear el directorio de destino. Mientras restaura, escribe el contenido en claro en un directorio temporal privado junto al destino y lo borra al terminar; si el proceso muere a mitad, borra los restos `.restore-*` y `.backup-*`.

La clave de backup no es la de `encryption`: para leer los cuerpos restaurados necesitas las dos. Guárdalas lejos de las copias; si pierdes la de backup, el archivo es irrecuperable.

## Exportación de un proyecto

```bash
postry export --data-dir ./data --project ID --out ./proyecto.ndjson
```

También con `--backend postgres`, o con `exportProject({ tenantId, projectId, destination })`. Escribe un registro JSON por línea (`type`: `message`, `inbound` o `event`), con adjuntos y MIME recibido en base64, en un archivo nuevo con permisos `600`. No incluye claves, secretos de proveedores o webhooks, usuarios, borradores ni plantillas, y oculta los códigos de confirmación de reenvío como la API. El archivo va en claro: protégelo. En SQLite el proceso no atiende nada más mientras exporta. Si un adjunto no se puede leer (por ejemplo, desde la CLI sobre PostgreSQL, que no configura `attachmentStore`), su `content` es `null` y se cuenta en `unavailableAttachments`.

## Permisos en Windows

Windows ignora los permisos `600` y `700` que Postry pide al crear la base, los adjuntos, el archivo de clave de API (`--key-file`), los backups y las exportaciones: heredan los de la carpeta. Usa una carpeta a la que solo llegue la cuenta que ejecuta Postry (por ejemplo, bajo `%LOCALAPPDATA%`) o restríngela con `icacls` antes de crear nada en ella.
