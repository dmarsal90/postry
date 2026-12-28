# Changelog

## Sin publicar (V6)

- Al actualizar (esquema SQLite 12, PostgreSQL 8) se marcan como texto literal los cuerpos guardados antes que imitaban un valor cifrado, que dejaban ilegible el buzón e impedían activar el cifrado.

## Sin publicar (remediación V4 y V5)

- **Cambio de comportamiento:** PostgreSQL conserva las mayúsculas de los destinatarios, como SQLite. Una clave de idempotencia usada antes con mayúsculas devolvería conflicto una vez.
- **Cambio de comportamiento:** guardar un borrador con un id inexistente devuelve 404 en ambos backends.
- Declaraciones TypeScript publicadas; `beforeId` en los listados; `getMessage` y `getDraft` en ambos backends.
- PostgreSQL: mismo router HTTP y receptor SMTP que SQLite (SPF, DKIM, DMARC, límites), cuota sin carrera, webhooks fuera de la transacción, esquema 7.
- Cifrado `pe2` ligado a tenant, proyecto, fila y campo; corregido un cuerpo entrante que podía romper el listado del buzón sin cifrado.
- SPF: prefijos `ip6`, sintaxis `//` de `a`/`mx` y `permerror` al superar el límite de consultas.
- Entregas: un lease agotado emite evento; los destinatarios ya confirmados cuentan en `partial_bounce`.
- Índices SQLite para borradores y almacenamiento entrante.

## Remediación V3

- **Cambio incompatible:** la firma de webhook cubre `timestamp.cuerpo` y añade `x-postry-timestamp`.
- **Cambio incompatible:** crear un mailbox o alias en un dominio ajeno responde 403 exista o no la dirección.
- **Cambio incompatible:** la entrega directa a redes privadas requiere `allowPrivateMx`.
- DKIM interoperable y con límites; SPF/DMARC/DSN y transporte SMTP endurecidos; SMTPUTF8.
- Estado `delivery_uncertain` resoluble; permisos y rotación de claves; límites por proyecto; borrado, retención y paginación; cifrado opcional en reposo; revalidación de dominios.

## 0.1.0 — 2026-12-25

- Primer incremento local con almacenamiento SQLite nativo, proyectos y claves acotadas, captura idempotente, API loopback, cliente y CLI.
- Cola SQLite con leases vencibles, backpressure y retry limitado; receptor SMTP de pruebas solo en loopback y API básica de buzones.
- No incluye entrega SMTP pública ni buzones completos.
