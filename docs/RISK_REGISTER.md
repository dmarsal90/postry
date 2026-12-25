# Registro de riesgos

| ID | Riesgo | Severidad | Tratamiento | Estado |
|---|---|---:|---|---|
| R-001 | `node:sqlite` experimental en Node 22 | Alta | Probar LTS actual y decidir addon/API antes de release | abierto |
| R-002 | DB y cuerpos sin cifrado | Alta | Externalizar clave maestra e implementar AEAD y rotación | abierto |
| R-003 | Sin entrega SMTP real | Alta | No anunciar entrega; fase 2 con validación de infraestructura | abierto |
| R-004 | Dependencias externas no verificadas por bloqueo DNS | Media | Reintentar cuando npm sea accesible; mantener lockfile | abierto |
| R-005 | Git metadata read-only | Media | Retomar rama/commits cuando `.git` sea escribible | abierto |
| R-006 | Scope/licencia npm no comprobados | Media | Verificar nombre, scope y decisión legal antes de release | abierto |
