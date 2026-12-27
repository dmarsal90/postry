# Arquitectura de seguridad

## Límites comprobados

- HTTP y SMTP se enlazan a loopback por defecto. La suite local usa instancias de Postry separadas; no se habilitó un listener público.
- SMTP entrante usa allowlist de destinatarios, límite de tamaño y límite de 100 RCPT. SQLite confirma la persistencia antes de contestar; la persistencia multi-destinatario PostgreSQL usa una transacción.
- Las lecturas y escrituras se filtran por tenant/proyecto autenticado y por permiso de la clave. Enviar o crear direcciones exige un dominio verificado por TXT, revalidado a diario. SQLite y PostgreSQL reservan globalmente direcciones mailbox/alias.
- El transporte saliente SMTP es código propio. `nodemailer@11.2.0` es dependencia auxiliar transitiva de `mailparser` y `smtp-server`, permitida por decisión explícita del propietario.
- No se registran bodies ni credenciales. Gitleaks se ejecuta sobre el árbol y el historial; ver evidencias en `audit/v3/`.

## Controles

- Entrega directa: solo direcciones públicas (MX fijado a la IP validada); el acceso a redes privadas requiere `allowPrivateMx`.
- Entrega incierta: estado `delivery_uncertain`, sin reenvío automático. Errores temporales se reintentan dentro de una ventana de 72 h.
- Abuso: límites por proyecto, cuota de almacenamiento entrante, tope de conexiones por IP y de mensajes por minuto.
- Reposo: cifrado AES-256-GCM opcional de cuerpos y MIME (ver [API.md](API.md)); archivos de base y backup con modo 0600.

## Limitaciones abiertas

- El cifrado opcional de cuerpos/MIME usa AES-256-GCM `pe2` con AAD por tenant, proyecto, tabla, ID y campo; `pe1` conserva lectura y se actualiza con `reencrypt()`. SQLite pasa regresiones de tamper/restart; la prueba de adaptador PostgreSQL está pendiente. Direcciones, asuntos, metadatos y eventos no se cifran; sin `encryption`, tampoco los cuerpos. No hay retención automática: `purge` se invoca explícitamente.
- Los listeners HTTP no implementan TLS ni rate limiting propio; la publicación requiere un proxy que los aporte.
- No hay antimalware, DNSBL ni reputación.
- CI, CodeQL e interoperabilidad con proveedores reales no se han ejecutado; la licencia no está aprobada.

## Referencias

Se consideran referencias de diseño OWASP ASVS, NIST SSDF, ISO/IEC 27001 e ISO/IEC 5055. No se afirma conformidad ni certificación. El estado y la evidencia actual están en [`COMPLIANCE_MATRIX.md`](COMPLIANCE_MATRIX.md), [`STATUS.md`](STATUS.md) y [`remediation/`](remediation/).
