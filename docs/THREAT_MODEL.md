# Modelo de amenazas (STRIDE)

Actualizado 2026-12-26. El modelo describe el candidato de remediación; no es certificación. La auditoría independiente mantiene el veredicto `NOT_READY`.

| Activo / flujo | Amenaza | Mitigación observada | Estado y evidencia |
|---|---|---|---|
| API key | Robo o abuso de credencial | Token aleatorio, hash en SQLite, proyecto derivado de credencial y revocación | Parcial; expiración/scopes granulares pendientes (028). |
| Datos y tenant | IDOR o interferencia cruzada | Filtrado por tenant/proyecto y claves compuestas; namespace único para direcciones | Parcial; pruebas de lectura/addresses pasan. Dominio remitente no se autoriza (005). |
| Dominio From | Suplantación y recepción sobre dominio ajeno | No existe prueba de propiedad DNS | FAIL HIGH (005); no operar envío multi-tenant. |
| MIME de entrada | Mensaje malformado, CPU/memoria, parser adversarial | Tamaño de mensaje y parsing local; no se exponen bodies en logs | Parcial; faltan pruebas prolongadas/fuzz y PostalMime no fue adoptado. |
| Archivo SQLite | Lectura o manipulación local | Directorio de datos restringido; backup disponible | Parcial; cifrado y verificación de modo 0600 pendientes (027). |
| Cola | Pérdida, duplicado o resultado incierto | Transacción, lease y retry persistente; heartbeat SQLite | Parcial; POSTRY-029 sigue sin estado `uncertain`; orden de claim mantiene B-tree temporal (025). |
| PostgreSQL | Caída de conexión, rollback parcial | Pool observa errores; DATA multi-destinatario en transacción | Pruebas independientes 008 y 015 pasan con PostgreSQL local 17.12. |
| SMTP entrante | Open relay y abuso de recursos | Listener loopback por defecto, allowlist RCPT, máximo 100 destinatarios, MIME persistido antes de respuesta | Parcial; límite RCPT pasa. Rate limit/cuotas y monopolio de conexiones pendientes (023). |
| SMTP saliente | SSRF a MX interno | No hay filtro público de direcciones MX/IP | FAIL (019); no usar transporte directo en un entorno con red sensible hasta resolverlo. |
| API HTTP | Request malformada o agotamiento de memoria | Tamaño acotado y parseo de rutas | Pruebas malformed-target pasan; leer cuerpos antes de autenticar permanece por revisar (040). |
| Secretos | Commit accidental o salida en logs | `.env` ignorado; Gitleaks v8.30.1 sin hallazgos en source/history | PASS para los escaneos ejecutados; no se montó `.env`. |
| Cadena de suministro | Dependencia vulnerable o licencia incompatible | Lockfile exacto, `npm audit` 0, inventario/notices/SBOM | Parcial; Semgrep y CodeQL no tienen run del candidato. Licencia propia pendiente. |
| Entrega pública | DNS/TLS/reputación e interoperabilidad | Despliegue no realizado | PENDING_EXTERNAL_VALIDATION; sin SMTP público ni correo real. |

Activos: credenciales API, cuerpos/MIME, direcciones, base de datos, eventos y claves DKIM configuradas por operador. Límites de confianza: proceso/host local, clientes API autenticados, remitentes SMTP externos, resolutores DNS, MX remotos y la base PostgreSQL cuando se habilita.
