# Análisis comparativo

Actualizado: 2026-12-27. La referencia externa no se consultó ni probó en la auditoría V4; sus capacidades actuales siguen sin verificar. Esta comparación describe límites observados en Postry, no una calificación de terceros.

| Área | Postry observado en V4 | Validación disponible |
|---|---|---|
| Modo local | SQLite, CLI/API/SDK, mailbox y SMTP loopback; captura local | `npm test`: 34 pass, 0 fail, 9 skip |
| Motor SMTP | Receptor y transporte propios; Nodemailer no es proveedor de entrega | SMTP de producto en loopback; público pendiente |
| Autenticación de dominio | DKIM local interoperable con mailauth; SPF/DMARC con pruebas locales | DNS público y verificador independiente adicional pendientes |
| Cola y persistencia | SQLite predeterminado; adaptador PostgreSQL optativo | ocho pruebas PostgreSQL omitidas sin servicio |
| Seguridad | npm run check sin errores y 86 advertencias ESLint Security | Semgrep/Gitleaks/CodeQL no disponibles en esta sesión |
| Distribución | `npm pack --dry-run` incluye 57 archivos | Falta instalación limpia del tarball y ejecución CLI/SDK |
| Entregabilidad | No validada con infraestructura pública ni buzones reales | Pendiente de staging; no se enviaron correos reales |

La suite V1 tiene 3 fallas y V2 tiene 2, analizadas en `audit/v4/INDEPENDENT_AUDIT_REPORT.md`; no se cuentan como PASS. El veredicto V4 permanece `NOT_READY`. No se debe usar esta tabla para afirmar superioridad, madurez o conformidad.
