# Backup y restauración

No hay comandos de backup/restore implementados todavía. No copies únicamente el archivo SQLite mientras esté abierto: SQLite puede tener WAL activo. Antes de uso operativo, implementar backup consistente con la API nativa SQLite, checksum, cifrado con clave separada y prueba de restauración. No existe RPO/RTO validado.
