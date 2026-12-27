# Registro de riesgos (V5)

| ID | Riesgo | Severidad | Tratamiento | Estado |
|---|---|---:|---|---|
| R-001 | `node:sqlite` experimental en Node 22 | Media | Matriz 22.13/22/24/26 ejecutada en local; revisar antes de release | aceptado solo tras decisión del propietario |
| R-004 | Interoperabilidad y entregabilidad sin staging | Alta | No anunciar llegada a inbox; preparar staging | pendiente externo |
| R-005 | CodeQL y CI remoto sin ejecutar sobre el candidato | Media | Ejecutar el workflow tras autorizar push | pendiente externo |
| R-008 | Dependencias transitivas; `nodemailer` 11.4.0 y parches de `mailparser`/`smtp-server` recién publicados sin adoptar | Media | Reevaluar pasada la antigüedad mínima; `npm audit` periódico | abierto, externo |
| R-009 | Licencia propietaria no aprobada | Media | Mantener `UNLICENSED`/`private: true` | pendiente legal |
| R-010 | Sin revisión humana independiente | Alta | Encargarla antes de release | pendiente humano |
| R-011 | Idempotencia: PostgreSQL ya no pasa a minúsculas los destinatarios; una clave antigua con mayúsculas daría conflicto una vez | Baja | Documentado en CHANGELOG | aceptable antes de la primera publicación |
