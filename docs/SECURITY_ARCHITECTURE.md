# Arquitectura de seguridad

## Límites iniciales

La base y sus cuerpos permanecen en el directorio indicado. HTTP solo escucha en loopback y exige API key ligada a un proyecto. SMTP loopback acepta `RCPT TO` solo para mailbox configurados sin ambigüedad y persiste MIME antes de 250. El listener público requiere opt-in, certificado TLS, validación SPF/DMARC y el mismo allowlist de destinatarios; AUTH está deshabilitado. El transporte saliente es propio, resuelve MX y usa STARTTLS oportunista o requerido según configuración. Las filas de entrega y eventos llevan tenant/proyecto. Webhooks HMAC se limitan al tenant/proyecto configurado y a URL loopback en esta fase. No se registran secretos ni cuerpos.

## Limitaciones

API keys solo se hashean; cuerpos y MIME no están cifrados en reposo. El límite de cola es local por proyecto y el parser SMTP tiene límite de 1 MiB por defecto. No hay MFA, rate limit por IP, escáner de malware ni auditoría inmutable. La interoperabilidad pública, reputación e inbox placement no están verificados. El MVP no es apto para datos de producción sensibles sin controles adicionales.

## Estándares

Se usarán como referencias de requisitos verificables OWASP ASVS 5.0, NIST SSDF, ISO/IEC 27001:2022 e ISO/IEC 5055:2021. No se afirma conformidad ni certificación.
