# Regresiones de la remediación

| Regresión | Origen | Evidencia |
|---|---|---|
| Modo local por CLI/API/ejemplo inutilizable (V2-018) | exigencia de TXT sin exención local | tarball-smoke.log |
| Reserva de dominios sin prueba de propiedad (V2-001) | tabla verified_domains con clave global | tenancy, postgres |
| Asunto válido que nunca se entrega (V2-008) | foldedHeader lanza | protocol, postgres |
| Direcciones UTF-8 en crudo (V2-010) | addressValue sustituye a encoded-word | protocol |
| Base con duplicados no arranca (V2-014) | migración 6 | upgrade |
| Enumeración de direcciones (V2-020) y TypeError como 400 (V2-019) | nuevos caminos de error | inspección |
| sendDraft diverge entre backends (V2-015) | nueva transacción PostgreSQL | postgres |

## Cambios de comportamiento incompatibles que hay que documentar
- Enviar, crear buzón o alias exige dominio verificado, también para datos existentes.
- `postry init` ya no crea el buzón y su salida JSON cambió.
- `createProject({tenantId:'local'})` crea el tenant implícitamente (un atajo para que pasara la prueba 030; decidir si se quiere).
- `maxAttempts` por defecto 5 → 20 y backoff desde 30 s.

## Verificado sin regresión
Suite original en Node 22.13, 22, 24 y 26; actualización desde una base 334964d sana (SQLite y PostgreSQL: datos y cola conservados); recuperación tras SIGKILL.
