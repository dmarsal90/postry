# Registro de riesgos V4

| ID | Riesgo | Severidad | Tratamiento | Estado |
|---|---|---:|---|---|
| R-001 | `node:sqlite` experimental en Node 22 y matriz Node 24/26 no ejecutada | Alta | Mantener SQLite predeterminado; ejecutar runtimes declarados y decidir plataforma antes de release | abierto |
| R-002 | Adaptador PostgreSQL no verificado en V4; cuota, webhook y cifrado tienen pruebas omitidas | Alta | Ejecutar tests de integración y contract tests con PostgreSQL aislado | pendiente de infraestructura |
| R-003 | AAD `pe2` contextual implementado; camino PostgreSQL no ejecutado | Media | Verificar pe1→pe2, tenant/fila/campo, rotación y restart con PostgreSQL | pendiente de infraestructura |
| R-004 | Interoperabilidad pública y entregabilidad sin staging | Alta | No anunciar llegada a inbox; preparar staging con SMTP/DNS/TLS reales | pendiente externo |
| R-005 | ESLint Security reporta 86 advertencias y herramientas Semgrep/Gitleaks/CodeQL no disponibles | Alta | Clasificar advertencias; ejecutar SAST sobre candidato en CI | abierto |
| R-006 | POSTRY-041: documentación y ejemplos no reconciliados integralmente | Media | Revisar documentos restantes y ejecutar ejemplos/tarball limpio | abierto |
| R-007 | POSTRY-042: fachada y adaptadores siguen acoplados, SQL duplicado y sin tipos estrictos | Media | Refactor hexagonal gradual con contract tests y tipado verificable | abierto |
| R-008 | Dependencias transitivas y supply chain | Media | Lockfile exacto, inventario de 141 paquetes, notices y SBOM; npm audit offline no es actual | abierto |
| R-009 | Licencia propietaria de Postry no aprobada | Media | Mantener `UNLICENSED`/`private:true`; obtener decisión legal antes de distribuir | pendiente legal |
