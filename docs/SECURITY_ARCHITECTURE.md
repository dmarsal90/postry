# Arquitectura de seguridad

## Límites comprobados

- HTTP y SMTP se enlazan a loopback por defecto. La suite local usa instancias de Postry separadas; no se habilitó un listener público.
- SMTP entrante usa allowlist de destinatarios, límite de tamaño y límite de 100 RCPT. SQLite confirma la persistencia antes de contestar; la persistencia multi-destinatario PostgreSQL usa una transacción.
- Las lecturas de API se filtran por tenant/proyecto autenticado. SQLite reserva globalmente direcciones mailbox/alias. La prueba de tenant no puede enviar desde un dominio que no demostró propiedad todavía no está implementada: POSTRY-005 es HIGH y bloquea cualquier uso multi-tenant de envío.
- El transporte saliente SMTP es código propio. `nodemailer@11.2.0` es dependencia auxiliar transitiva de `mailparser` y `smtp-server`, permitida por decisión explícita del propietario.
- No se registran bodies ni credenciales. Gitleaks 8.30.1 no detectó fugas en el snapshot sanitizado ni en 26 commits.

## Limitaciones abiertas

- No se filtran MX/IP privados antes de conectar (POSTRY-019).
- No hay estado durable de entrega `uncertain` cuando el peer puede haber aceptado DATA (POSTRY-029).
- La política de retry aún no demuestra ventana configurable de 72 h con reloj simulado y paridad PostgreSQL (POSTRY-046).
- Rate limiting por IP, cuotas y límites anti-monopolio SMTP siguen pendientes (POSTRY-023).
- Bodies/MIME no se cifran en reposo; retención/borrado aún no se implementan como política (POSTRY-026/027).
- El plan de claim SQLite mantiene un B-tree temporal de ordenación (POSTRY-025).
- CodeQL/Semgrep no se ejecutaron sobre un commit candidato; la licencia propia no está aprobada.

## Referencias

Se consideran referencias de diseño OWASP ASVS, NIST SSDF, ISO/IEC 27001 e ISO/IEC 5055. No se afirma conformidad ni certificación. El estado y la evidencia actual están en [`COMPLIANCE_MATRIX.md`](COMPLIANCE_MATRIX.md), [`STATUS.md`](STATUS.md) y [`remediation/`](remediation/).
