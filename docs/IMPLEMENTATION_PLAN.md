# Plan de implementación

## Fase 0 — Fundaciones

1. Registrar toolchain y decisión de runtime/SQLite en ADR.
2. Crear estructura, instrucciones, documentación de producto/técnica, límites de seguridad y plan de pruebas.
3. Preparar empaquetado reproducible sin dependencias de runtime y quality gates locales.
4. Dejar explícitos los bloqueos de red/permisos y tareas sin evidencia.

**Salida:** instalación reproducible desde tarball, comandos de verificación ejecutables, decisiones y riesgos registrados. Sin publicación.

## Fase 1 — Paquete embebible mínimo

1. Migraciones SQLite, directorio con permisos restringidos y cierre idempotente.
2. Tenants/proyectos, API keys con digest, buzones y comprobación de autorización.
3. Cola persistente local con captura durable e idempotencia.
4. API REST ligada a loopback, cliente HTTP y CLI `init`, `doctor`, `start`, `version`.
5. Pruebas de seguridad negativas y persistencia tras reinicio; instalar el tarball en un proyecto temporal limpio.

**Salida:** flujo local E2E repetible con captura, worker de cola durable y receptor SMTP de prueba loopback. Adjuntos/BlobStorage separado, cifrado en reposo y auth de usuarios quedan explícitamente fuera hasta implementarse.

## Fase 2 — SMTP propio y autenticación de dominio

Postry implementa su receptor SMTP entrante y su transporte SMTP saliente. El envío directo resuelve MX; no depende de una plataforma relay. El listener público requiere habilitación explícita, TLS y validación SPF/DMARC. Por defecto, los listeners siguen ligados a loopback.

### Criterios de aceptación

1. **Validación funcional local:** pruebas de integración entre instancias independientes de Postry para SMTP entrante y saliente, STARTTLS, firma/verificación DKIM, SPF/DMARC, rebotes 5xx, reintentos 4xx e interrupciones, persistencia/reinicio, prevención de open relay, aislamiento tenant/proyecto y eventos/webhooks firmados.
2. **Validación de interoperabilidad pública:** comprobar resolución MX, conexiones desde Internet, TLS/certificados, puertos y comportamiento entre MTAs con un staging bajo dominio controlado. Pendiente hasta disponer de infraestructura compatible.
3. **Validación de entregabilidad real:** comprobar aceptación remota, rebotes asíncronos, autenticación alineada, reputación e inbox placement con destinatarios de prueba autorizados. Pendiente hasta realizar pruebas externas; el gate local no lo acredita.

Las categorías 2 y 3 no bloquean el comienzo de fases posteriores. Su estado pendiente no se presentará como interoperabilidad ni entregabilidad pública verificada.

## Fase 3 — Buzones y proveedores

### Validación funcional local

Persistencia de drafts, edición y envío desde draft; alias que enrutan a un mailbox existente; plantillas con interpolación segura; agrupación de mensajes entrantes por identificadores de hilo; y contratos de forma para adaptadores OAuth/SMTP/IMAP con fixtures locales. Se prueba aislamiento tenant/proyecto y migración/reinicio.

### Validación de interoperabilidad de proveedores

Contratos HTTP/OAuth/IMAP contra servicios externos de staging con scopes y credenciales de prueba. Pendiente de cuentas autorizadas e infraestructura compatible. Los fixtures locales no acreditan compatibilidad con un proveedor.

### Validación operativa

Renovación/revocación de tokens, reconciliación y sincronización remota, rate limits y manejo de conflictos. Pendiente de pruebas externas. No bloquea el desarrollo de fases posteriores mientras el producto no anuncie esos proveedores como listos.

Estado actual del incremento: el núcleo local y sus endpoints HTTP/`PostryClient` para drafts, alias, plantillas y threading están implementados. Los contratos están definidos; los adaptadores completos OAuth/IMAP y su validación de proveedor siguen pendientes.

## Fase 4 — Perfil escalable

### Validación funcional local

Backup SQLite consistente, checksum, restauración e integridad se prueban sin servicios externos. `PostgresQueue` se prueba contra PostgreSQL 17.12 con workers en pools independientes, lease recovery, retry y scope. `S3ObjectStore` se prueba con fixture local de firma AWS SigV4, prefijo tenant/proyecto y operaciones CRUD. Mantener paridad de API entre backends también es criterio local.

### Validación de infraestructura

La cola y el store PostgreSQL se verifican con PostgreSQL 17.12 local y CI usa la misma versión. API, listener SMTP entrante, worker SMTP saliente y CLI tienen rutas PostgreSQL locales; el listener se limita a loopback y captura trabajos si no se configura un transporte saliente. La validación de S3 contra MinIO/S3 y la interoperabilidad SMTP pública siguen pendientes. El fixture local no acredita compatibilidad de proveedor.

### Validación operativa

Crash/recovery, backup remoto, restore, RPO/RTO y benchmark con hardware/configuración publicados. Pendiente. No bloquea el desarrollo de fases posteriores.

Estado actual: backup/restore SQLite está implementado. `PostgresStore` cubre tenants/proyectos, claves, mailboxes, drafts, alias, plantillas, persistencia entrante/saliente, eventos y cola; `listenApi()` expone sus flujos HTTP. El CLI puede inicializar y arrancar el backend PostgreSQL en loopback. La fachada `Postry` permanece como motor SQLite y no se anuncia una migración automática entre motores. `S3ObjectStore` tiene CRUD SigV4 probado contra fixture, pero no contra MinIO/S3 real.

## Fase 5 — Dashboard y UX

Dashboard optativo servido por la API local para revisar mailboxes, mensajes entrantes y cola. `PostryClient` expone el listado scoped de mailboxes; OpenAPI 3.1 describe el contrato REST y `examples/local-mailbox.mjs` muestra el flujo seguro de captura local. La API key se conserva solo en memoria de la página, el render de mensajes usa `textContent` y la respuesta del dashboard limita recursos con CSP.

Gate funcional local: suite con PostgreSQL 17.12 y SQLite, `npm run check`, `npm run pack:check`, aislamiento por API key y revisión estática de semántica/teclado/estados. No hay prueba con lector de pantalla ni auditoría WCAG automatizada disponible en el entorno; no se afirma certificación.

## Fase 6 — Hardening y release candidate

Revisión independiente, regresión/fuzz, SBOM, documentación operativa y gates completos. Publicación requiere autorización aparte. La revisión técnica de dependencias está en [DEPENDENCY_REVIEW.md](DEPENDENCY_REVIEW.md), el texto propietario está en borrador en [LICENCIA_PROPIETARIA_BORRADOR.md](LICENCIA_PROPIETARIA_BORRADOR.md) y el gate SAST se especifica en [SAST_SETUP.md](SAST_SETUP.md). Siguen pendientes la ejecución SAST, revisión legal y revisión independiente.

## Backlog abierto

- [x] Publicar repo y CI: PR #1 se fusionó tras 3/3 checks verdes.
- [ ] Confirmar compatibilidad de una versión Node LTS actual con `node:sqlite`; Node 22 local funciona con advertencia experimental.
- [ ] Cifrar API key material/secretos con clave maestra externa antes de uso productivo.
- [ ] Validación completa MIME, adjuntos, límites por tenant y políticas de retención.
- [x] SMTP local controlado, worker durable, lease recovery y backpressure; evidencia en `docs/EVIDENCE_INDEX.md`.
- [x] SCA npm sin findings altos/críticos; generar SBOM en CI. Falta SAST y revisar licencias transitivas en release.
- [ ] Obtener decisión del propietario sobre licencia antes de distribuir públicamente.
