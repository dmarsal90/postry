# Registro de riesgos

| ID | Riesgo | Severidad | Tratamiento | Estado |
|---|---|---:|---|---|
| R-001 | `node:sqlite` experimental en Node 22 | Alta | Probar LTS actual y decidir addon/API antes de release | abierto |
| R-002 | DB y cuerpos sin cifrado | Alta | Externalizar clave maestra e implementar AEAD y rotación | abierto |
| R-003 | Interoperabilidad pública y entregabilidad sin staging | Alta | Mantener categorías externas pendientes; no anunciar llegada a inbox | abierto |
| R-004 | Dependencias transitivas y supply chain | Media | Versiones exactas, npm audit y SBOM en CI; alternativa MIT seleccionada para `mailsplit`; ejecutar SAST y decidir política sobre Nodemailer runtime | abierto |
| R-005 | Git metadata fuera de raíz escribible | Baja | Escritura local del índice autorizada y usada para commits; preservar archivos no rastreados | resuelto |
| R-006 | Scope/licencia npm no comprobados | Media | Nombres `postry` y `@postry/core` dieron 404; confirmar disponibilidad, permisos y decisión legal antes de release | abierto |
