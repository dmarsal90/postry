# Veredicto V4

## NOT_READY

La rama V4 no es candidata lista para beta o release. Los checks de producto SQLite/loopback pasan, pero permanecen defectos internos y gates sin evidencia.

### Gates internos abiertos

- El inventario de 84 IDs marca 48 `FIXED_VERIFIED`, 1 prueba `FALSE_POSITIVE_VERIFIED`, 30 `PENDING_EXTERNAL_VALIDATION`, 1 `PENDING_LEGAL_APPROVAL` y 4 `NOT_FIXED`; revisar `MASTER_FINDINGS_STATUS.json`.
- V4-001 y V4-002 tienen cambios y pruebas añadidas, pero la validación de PostgreSQL no ocurrió. POSTRY-030 se revalidó con SDK y CLI desde el tarball; instalación npm limpia permanece pendiente por falta de caché/red.
- V4-003: `pe2` ya liga AES-GCM al contexto y SQLite pasa pruebas de migración/tamper/reinicio; la validación equivalente del adaptador PostgreSQL permanece pendiente.
- POSTRY-041 y POSTRY-042 continúan abiertos; documentación completa y arquitectura hexagonal/tipado estricto no están terminados.
- 86 advertencias ESLint Security no se han clasificado individualmente.
- V1 mantiene tres fallas; V2 mantiene dos. Sus casos sospechosos fueron analizados, pero la cobertura histórica completa no se puede declarar superada.
- Sin validación PostgreSQL, contract tests ejecutados, Node 24/26 ni campaña de rendimiento V4. La instalación npm limpia del tarball no se pudo completar por `ENOTCACHED`; el smoke con dependencias del workspace sí pasó.

### Pendientes externos

CI/CodeQL remoto, SMTP público, entregabilidad real, proveedores reales, aprobación legal y auditoría humana independiente.

No se afirma certificación ISO ni conformidad completa con ISO/IEC 27001:2022, ISO/IEC 5055:2021, OWASP ASVS 5.0 o NIST SSDF. No se publicó ni hizo merge.
