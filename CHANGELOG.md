# Changelog

## Sin publicar (remediación V3)

- **Cambio incompatible:** la firma de webhook cubre `timestamp.cuerpo` y añade `x-postry-timestamp`.
- **Cambio incompatible:** crear un mailbox o alias en un dominio ajeno responde 403 exista o no la dirección.
- **Cambio incompatible:** la entrega directa a redes privadas requiere `allowPrivateMx`.
- DKIM interoperable y con límites; SPF/DMARC/DSN y transporte SMTP endurecidos; SMTPUTF8.
- Estado `delivery_uncertain` resoluble; permisos y rotación de claves; límites por proyecto; borrado, retención y paginación; cifrado opcional en reposo; revalidación de dominios.

## 0.1.0 — 2026-12-25

- Primer incremento local con almacenamiento SQLite nativo, proyectos y claves acotadas, captura idempotente, API loopback, cliente y CLI.
- Cola SQLite con leases vencibles, backpressure y retry limitado; receptor SMTP de pruebas solo en loopback y API básica de buzones.
- No incluye entrega SMTP pública ni buzones completos.
