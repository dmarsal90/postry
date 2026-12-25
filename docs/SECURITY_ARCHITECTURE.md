# Arquitectura de seguridad

## Límites iniciales

La base y sus cuerpos permanecen en el directorio indicado. HTTP solo debe escuchar en loopback. Todas las operaciones remotas exigen API key ligada a un proyecto. Las consultas deben llevar tenant y proyecto desde el contexto autenticado. No se registran secretos ni cuerpos.

## Limitaciones

API keys solo se hashean; cuerpos de correo no están cifrados en reposo. No hay MFA, control de cuota, rate limit, escáner de malware ni auditoría inmutable. El MVP no es apto para datos de producción sensibles sin controles adicionales.

## Estándares

Se usarán como referencias de requisitos verificables OWASP ASVS 5.0, NIST SSDF, ISO/IEC 27001:2022 e ISO/IEC 5055:2021. No se afirma conformidad ni certificación.
