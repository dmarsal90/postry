# Backup y restauración

El motor expone backup y restauración consistente de SQLite desde la API Node. No copies el archivo activo con `cp`: puede haber un WAL abierto.

```js
const snapshot = await postry.backup({ destination: '/var/backups/postry/snapshot.sqlite' });
console.log(snapshot.sha256, snapshot.sizeBytes);

const restored = await Postry.restore({
  backupPath: snapshot.path,
  dataDir: '/var/lib/postry-restored',
});
```

`backup()` ejecuta `VACUUM INTO`, crea el archivo con modo `0600` cuando el sistema lo permite y devuelve su SHA-256. Rechaza sobreescribir el destino. `Postry.restore()` exige un directorio de destino sin una base con el mismo nombre, comprueba `PRAGMA integrity_check` antes de copiar y abre la base restaurada mediante las migraciones normales. La restauración no borra archivos existentes.

Este mecanismo no cifra el snapshot. Protege el archivo con permisos locales, pero el operador debe elegir un destino protegido y añadir cifrado/retención para copias fuera del host. No hay RPO/RTO, backup remoto ni recuperación crash-consistent probados todavía.
