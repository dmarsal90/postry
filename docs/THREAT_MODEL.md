# Modelo de amenazas (STRIDE)

Actualizado 2026-12-27. Describe el candidato V5; no es certificación. Evidencia en `audit/v5/`.

| Activo / flujo | Amenaza | Mitigación | Residual |
|---|---|---|---|
| API key | Robo o abuso | Token aleatorio guardado como hash, permisos, expiración, rotación y revocación | Sin MFA ni rate limiting HTTP |
| Datos por tenant | IDOR, interferencia cruzada | Filtrado por tenant/proyecto, ids ajenos o mal formados devuelven 404 en ambos backends | Aislamiento lógico en una misma base |
| Dominio From | Suplantación | Prueba TXT por proyecto y revalidación diaria | DNS real sin validar |
| MIME, DKIM, SPF, DSN | Entrada adversarial, CPU/memoria | Límites de tamaño, firmas y consultas DNS; fuzzing acotado y expresiones con escalado lineal medido | Sin fuzzing prolongado |
| Base de datos | Lectura o manipulación local | Modo 0600; AES-256-GCM optativo ligado a fila y columna | Direcciones y asuntos en claro |
| Contenido hostil | Cuerpo que imita un valor cifrado y rompe lecturas | Prefijo literal al guardar sin clave | — |
| Cola | Pérdida, duplicado, resultado incierto | Transacciones, leases, `delivery_uncertain`, máximo de intentos con evento | No se promete exactly-once |
| Cuotas | Carrera entre workers | Bloqueo de la fila del proyecto | — |
| SMTP entrante | Open relay, abuso | Loopback por defecto, allowlist RCPT, límites de conexiones y tasa por IP, cuota, DMARC | Público sin probar |
| SMTP saliente | SSRF a MX interno | Solo direcciones públicas, IP fijada; `allowPrivateMx` explícito | — |
| Webhooks | Falsificación, repetición | HMAC con timestamp; HTTP fuera de la transacción | Un destino, loopback |
| API HTTP | Peticiones hostiles | Autenticación antes de leer el cuerpo, límites, errores sin detalle interno | Sin TLS propio |
| Secretos | Commit o logs | `.env` ignorado, Gitleaks sobre árbol e historial, sin cuerpos en logs | — |
| Cadena de suministro | Dependencia vulnerable o licencia incompatible | Versiones exactas, lockfile, `npm audit`, SBOM, inventario de licencias | Licencia propia sin aprobar |
| Entrega pública | DNS/TLS/reputación | No desplegado | Validación externa pendiente |

Límites de confianza: proceso y host local, clientes API autenticados, remitentes SMTP externos, resolutores DNS, MX remotos y PostgreSQL cuando se habilita.
