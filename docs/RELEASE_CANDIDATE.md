# Preparación de release candidate

Este documento describe una verificación previa a una posible versión. No autoriza publicar el paquete, desplegar SMTP público ni enviar correo real.

## Gates del repositorio

En cada pull request, CI ejecuta Node 22, 24 y 26, instalación desde `package-lock.json`, `npm run check`, `npm test` contra PostgreSQL 17.12, `npm audit --audit-level=high`, generación y archivo de SBOM CycloneDX, y `npm pack --dry-run`.

Para repetir los gates funcionales localmente, usa una instancia PostgreSQL de prueba enlazada a loopback y define `POSTRY_TEST_POSTGRES_URL`. No reutilices una base con datos de usuario.

## Pendientes antes de distribuir

- Revisión independiente del código y cierre de observaciones.
- Escaneo SAST y revisión de licencias de dependencias transitivas.
- Revisar la expresión declarada `(MIT OR EUPL-1.1+)` de `@zone-eu/mailsplit` y la presencia transitiva de `nodemailer`; el inventario está en [DEPENDENCY_REVIEW.md](DEPENDENCY_REVIEW.md).
- Convertir la preferencia de licencia propietaria con fuente visible en texto legal revisado: el uso comercial requiere autorización previa; concretar los términos sobre copia, redistribución y obras derivadas.
- Revisión del nombre y permisos del registro npm al momento de la publicación.
- Instalación limpia desde el tarball y revisión del changelog, provenance y metadatos.
- Si se pretende SMTP público: staging con IP/DNS/certificado, interoperabilidad autorizada y pruebas de entregabilidad en buzones propios. Ver [SMTP_STAGING.md](SMTP_STAGING.md).

La fase funcional local puede avanzar sin staging público, pero no debe presentarse como interoperabilidad pública ni entregabilidad comprobada. La publicación npm sigue separada y requiere autorización explícita.
