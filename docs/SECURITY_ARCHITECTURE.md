# Arquitectura de seguridad

## Límites iniciales

La base y sus cuerpos permanecen en el directorio indicado. HTTP solo escucha en loopback y exige API key ligada a un proyecto. SMTP de prueba no usa AUTH/STARTTLS, se liga exclusivamente a loopback y acepta `RCPT TO` solo para direcciones de mailbox configuradas sin ambigüedad. El commit SQLite del MIME ocurre antes del 250. Las consultas HTTP derivan tenant/proyecto de la key y mailbox IDs se filtran por ambos scopes. No se registran secretos ni cuerpos.

## Limitaciones

API keys solo se hashean; cuerpos y MIME no están cifrados en reposo. El límite de cola es local por proyecto y el parser SMTP tiene límite de 1 MiB por defecto. No hay MFA, rate limit por IP, escáner de malware ni auditoría inmutable. El MVP no es apto para datos de producción sensibles sin controles adicionales.

## Estándares

Se usarán como referencias de requisitos verificables OWASP ASVS 5.0, NIST SSDF, ISO/IEC 27001:2022 e ISO/IEC 5055:2021. No se afirma conformidad ni certificación.
