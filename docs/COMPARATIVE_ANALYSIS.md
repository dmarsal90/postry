# Análisis comparativo

Actualizado: 2026-12-27. No se consultó ni probó ninguna referencia externa: esta tabla describe límites observados en Postry, no califica a terceros.

| Área | Postry | Validación |
|---|---|---|
| Modo local | SQLite, CLI/API/SDK, buzones y SMTP loopback | Instalación limpia del tarball sin red |
| Motor SMTP | Receptor y transporte propios; sin proveedor relay | Loopback; público pendiente |
| Autenticación de dominio | DKIM, SPF, DMARC | Local y `mailauth`; DNS real pendiente |
| Persistencia | SQLite predeterminado, PostgreSQL optativo | Mismo contrato en ambos |
| Distribución | Paquete npm privado con tipos | No publicado; licencia pendiente |
| Entregabilidad | No validada | Sin correos reales |
| Ausente | Gmail API, Graph, IMAP, OAuth, submission, adjuntos por API, ARC, supresión, anti-spam, Redis | Ver matriz de capacidades del README |

No se debe usar esta tabla para afirmar superioridad, madurez o conformidad.
